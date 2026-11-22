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


def peer_spiffe_id(der: bytes) -> str | None:
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None
    uris = [u for u in san.get_values_for_type(x509.UniformResourceIdentifier) if u.startswith("spiffe://")]
    return uris[0] if len(uris) == 1 else None


class ServiceClient:
    def __init__(self, base_url: str, *, verify: ssl.SSLContext | bool, expected_id: str | None,
                 timeout: float = 15.0, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._expected = expected_id
        self.http = httpx.AsyncClient(base_url=base_url, verify=verify, timeout=timeout, transport=transport,
                                      headers={"Accept": "application/json"})

    async def aclose(self) -> None:
        await self.http.aclose()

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
            try:
                resp = await self.http.request(method, path, json=json, params=params, headers=hdrs)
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
            await asyncio.sleep(delay + random.uniform(0, delay))
            delay *= 2
        raise Transient("unreachable")
