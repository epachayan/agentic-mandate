"""Reads payment status from the bank agent over SPIFFE mTLS, with a token of its own.

The client's token is never passed on (the MCP specification forbids it, and the bank would refuse its audience): it is
exchanged (RFC 8693) for one whose only audience is the bank agent and whose only scope is payments:read.
"""

from __future__ import annotations

import os
import ssl
import time
import uuid
from typing import Any
from urllib.parse import quote

import httpx
import jwt
from cryptography import x509

from .auth import Caller
from .config import Settings

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"


class UnavailableError(Exception):
    """No answer from the bank agent or the authorization server. It says nothing about any payment."""


def peer_spiffe_id(der: bytes) -> str | None:
    """The one SPIFFE ID in a certificate, or None."""
    try:
        san = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return None
    ids = [u for u in san.get_values_for_type(x509.UniformResourceIdentifier) if u.startswith("spiffe://")]
    return ids[0] if len(ids) == 1 else None


class Svid:
    """A TLS context that follows the SVID files: spiffe-helper replaces them well before the hour they live."""

    def __init__(self, cert: str, key: str, bundle: str) -> None:
        self._files = (cert, key, bundle)
        self._stamp: tuple[int, ...] = ()
        self.context = self._load()

    def _load(self) -> ssl.SSLContext:
        stamp = tuple(os.stat(f).st_mtime_ns for f in self._files)
        cert, key, bundle = self._files
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False  # replaced by the SPIFFE ID check
        ctx.load_verify_locations(cafile=bundle)
        ctx.load_cert_chain(cert, key)
        self._stamp = stamp
        return ctx

    def refresh(self) -> bool:
        """Loads changed files. False when nothing changed, or when the files are caught half written."""
        try:
            if tuple(os.stat(f).st_mtime_ns for f in self._files) == self._stamp:
                return False
            self.context = self._load()
        except (OSError, ssl.SSLError):
            return False
        return True


class BankClient:
    """Payment status for one user at a time."""

    def __init__(self, s: Settings, *, idp: httpx.AsyncClient, svid: Svid | None,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._s, self._idp, self._svid, self._transport = s, idp, svid, transport
        self._http = self._client()
        self._active: dict[httpx.AsyncClient, int] = {}
        self._retired: set[httpx.AsyncClient] = set()

    def _client(self) -> httpx.AsyncClient:
        verify = self._svid.context if self._svid else True
        return httpx.AsyncClient(base_url=self._s.bank_url, verify=verify, transport=self._transport, timeout=10,
                                 headers={"Accept": "application/json"})

    async def aclose(self) -> None:
        for client in (self._http, *self._retired):
            await client.aclose()

    async def _release(self, client: httpx.AsyncClient) -> None:
        remaining = self._active[client] - 1
        if remaining:
            self._active[client] = remaining
        else:
            del self._active[client]
            if client in self._retired:
                self._retired.remove(client)
                await client.aclose()

    async def payment(self, caller: Caller, payment_id: str) -> dict[str, Any] | None:
        """One payment of the caller's user, or None: not found, or somebody else's."""
        body = await self._get(caller, "/v1/payment-status/" + quote(payment_id, safe=""))
        if body is not None and body.get("payment_id") != payment_id:
            raise UnavailableError("bank agent: an answer about another payment")
        return body

    async def recent(self, caller: Caller) -> list[dict[str, Any]]:
        """The user's latest payments, newest first."""
        body = await self._get(caller, "/v1/payment-status")
        payments = body.get("payments") if body is not None else None
        if not isinstance(payments, list) or not all(isinstance(p, dict) for p in payments):
            raise UnavailableError("bank agent: unexpected body")
        return payments

    async def _get(self, caller: Caller, path: str) -> dict[str, Any] | None:
        token = await self._exchange(caller.token)
        if self._svid is not None and self._svid.refresh():
            old = self._http
            self._http = self._client()
            if self._active.get(old, 0):
                self._retired.add(old)
            else:
                await old.aclose()
        client = self._http
        self._active[client] = self._active.get(client, 0) + 1
        try:
            resp = await client.get(path, headers={"Authorization": f"Bearer {token}"})
            self._check_peer(resp)
            if resp.status_code == 404 and resp.headers.get("content-type", "").startswith("application/problem+json"):
                return None
            if resp.status_code != 200:
                raise UnavailableError(f"bank agent: HTTP {resp.status_code}")
            body = resp.json()
        except (httpx.HTTPError, ValueError) as e:
            raise UnavailableError(f"bank agent: {type(e).__name__}") from e
        finally:
            await self._release(client)
        if not isinstance(body, dict):
            raise UnavailableError("bank agent: unexpected body")
        return body

    def _check_peer(self, resp: httpx.Response) -> None:
        if self._svid is None:
            return  # tests only: Settings has no such mode
        stream = resp.extensions.get("network_stream")
        tls = stream.get_extra_info("ssl_object") if stream is not None else None
        der = tls.getpeercert(binary_form=True) if tls is not None else None
        peer = peer_spiffe_id(der) if der else None
        if peer != self._s.bank_spiffe_id:
            raise UnavailableError(f"peer is {peer}, expected {self._s.bank_spiffe_id}")

    async def _exchange(self, subject_token: str) -> str:
        form = {"grant_type": TOKEN_EXCHANGE, "subject_token": subject_token, "subject_token_type": ACCESS_TOKEN,
                "requested_token_type": ACCESS_TOKEN, "audience": self._s.bank_audience, "scope": self._s.bank_scope}
        auth: httpx.BasicAuth | None = None
        if self._s.client_auth == "client_secret_basic":
            auth = httpx.BasicAuth(self._s.client_id, self._s.client_secret or "")
        else:
            form |= {"client_id": self._s.client_id, "client_assertion": self._assertion(),
                     "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}
        try:
            resp = await self._idp.post(self._s.oidc_token_endpoint, data=form, auth=auth or httpx.USE_CLIENT_DEFAULT,
                                        headers={"Accept": "application/json"})
            if resp.status_code != 200:
                raise UnavailableError(f"token exchange: HTTP {resp.status_code}")
            return str(resp.json()["access_token"])
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            raise UnavailableError(f"token exchange: {type(e).__name__}") from e

    def _assertion(self) -> str:
        now = int(time.time())
        return jwt.encode({"iss": self._s.client_id, "sub": self._s.client_id, "aud": self._s.oidc_issuer, "jti": uuid.uuid4().hex,
                           "iat": now, "exp": now + 60}, self._s.client_key_pem or "", algorithm="ES256",
                          headers={"kid": self._s.client_key_id} if self._s.client_key_id else None)
