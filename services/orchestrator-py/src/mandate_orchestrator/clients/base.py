"""HTTP clients for the gateway and the bank agent over SPIFFE mTLS.

SVIDs are files maintained by spiffe-helper. The TLS layer verifies the peer chains to the trust
bundle; SPIFFE certificates carry no DNS name, so hostname checking is replaced by checking the
peer's URI SAN against the expected SPIFFE ID on every response. Python's ssl module has no
verification callback, so this check runs after the handshake rather than inside it: a peer with
a valid SVID for the wrong workload is detected and the response discarded. Mesh deployments that
terminate mTLS in a sidecar can use svid_mode=insecure-dev only behind that sidecar.
"""

from __future__ import annotations

import asyncio
import os
import random
import ssl
from dataclasses import dataclass, field
from typing import Any

import httpx
from cryptography import x509


@dataclass
class Problem(Exception):
    status: int
    type: str
    detail: str = ""
    body: dict = field(default_factory=dict)

    def __str__(self) -> str:
        return f"HTTP {self.status} {self.type}: {self.detail}"

    @property
    def kind(self) -> str:
        return self.type.rsplit("/", 1)[-1]


class Transient(Exception):
    """Network error or 5xx/429 after retries; safe to retry later (all calls are idempotent)."""


class WrongPeer(Exception):
    pass


def spiffe_context(cert: str, key: str, bundle: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False  # replaced by the SPIFFE ID check
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=bundle)
    ctx.load_cert_chain(cert, key)
    return ctx


class SvidFiles:
    """The TLS context of the SVID files, renewed when they change. An SVID lives an hour and spiffe-helper replaces
    the files before that, so a context built once at start-up stops being accepted."""

    def __init__(self, cert: str, key: str, bundle: str) -> None:
        self._files = (cert, key, bundle)
        self._stamp = self._mtimes()
        self.context = spiffe_context(*self._files)

    def _mtimes(self) -> tuple[int, ...]:
        return tuple(os.stat(f).st_mtime_ns for f in self._files)

    def current(self) -> ssl.SSLContext:
        """The context for new connections: the files' present content, or the last good one while they are replaced."""
        try:
            stamp = self._mtimes()
            if stamp != self._stamp:
                self.context, self._stamp = spiffe_context(*self._files), stamp
        except (OSError, ssl.SSLError):
            pass  # caught half written; the next call tries again
        return self.context


def peer_spiffe_id(der: bytes) -> str | None:
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None
    uris = [u for u in san.get_values_for_type(x509.UniformResourceIdentifier) if u.startswith("spiffe://")]
    return uris[0] if len(uris) == 1 else None


class ServiceClient:
    def __init__(self, base_url: str, *, verify: SvidFiles | bool, expected_id: str | None,
                 timeout: float = 15.0, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._expected = expected_id
        self._svid = verify if isinstance(verify, SvidFiles) else None
        self._tls: ssl.SSLContext | bool = verify.current() if isinstance(verify, SvidFiles) else verify
        self._base_url, self._timeout, self._transport = base_url, timeout, transport
        self.http = self._client()
        self._active: dict[httpx.AsyncClient, int] = {}
        self._retired: set[httpx.AsyncClient] = set()

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(base_url=self._base_url, verify=self._tls, timeout=self._timeout, transport=self._transport,
                                 headers={"Accept": "application/json"})

    async def _follow_svid(self) -> None:
        """Moves to a new connection pool after the SVID changed. Calls in flight finish on the old one."""
        if self._svid is not None and (tls := self._svid.current()) is not self._tls:
            old = self.http
            self._tls = tls
            self.http = self._client()
            if self._active.get(old, 0):
                self._retired.add(old)
            else:
                await old.aclose()

    async def _release(self, client: httpx.AsyncClient) -> None:
        remaining = self._active[client] - 1
        if remaining:
            self._active[client] = remaining
        else:
            del self._active[client]
            if client in self._retired:
                self._retired.remove(client)
                await client.aclose()

    async def aclose(self) -> None:
        for client in (self.http, *self._retired):
            await client.aclose()

    def _check_peer(self, resp: httpx.Response) -> None:
        if self._expected is None:
            return
        stream = resp.extensions.get("network_stream")
        sslobj = stream.get_extra_info("ssl_object") if stream is not None else None
        if sslobj is None:
            raise WrongPeer("expected an mTLS connection")
        der = sslobj.getpeercert(binary_form=True)
        got = peer_spiffe_id(der) if der else None
        if got != self._expected:
            raise WrongPeer(f"peer is {got}, expected {self._expected}")

    async def request(self, method: str, path: str, *, token: str, json: Any = None, params: dict | None = None,
                      headers: dict[str, str] | None = None, ok: tuple[int, ...] = (200,), attempts: int = 4) -> tuple[int, dict]:
        hdrs = {"Authorization": f"Bearer {token}", **(headers or {})}
        delay = 0.25
        for attempt in range(1, attempts + 1):
            await self._follow_svid()
            client = self.http
            self._active[client] = self._active.get(client, 0) + 1
            try:
                resp = await client.request(method, path, json=json, params=params, headers=hdrs)
                self._check_peer(resp)
            except (httpx.TransportError, httpx.TimeoutException) as e:
                if attempt == attempts:
                    raise Transient(str(e)) from e
            else:
                body = resp.json() if resp.content and "json" in resp.headers.get("content-type", "") else {}
                if resp.status_code in ok:
                    return resp.status_code, body
                if resp.status_code in (429, 502, 503, 504) or resp.status_code >= 500:
                    if attempt == attempts:
                        raise Transient(f"HTTP {resp.status_code} from {path}")
                else:
                    raise Problem(resp.status_code, body.get("type", "about:blank"), body.get("detail", ""), body)
            finally:
                await self._release(client)
            await asyncio.sleep(delay + random.uniform(0, delay))
            delay *= 2
        raise Transient("unreachable")
