"""OAuth 2.1 client for the agent.

* user tokens: refresh grant for the linked user, then RFC 8693 token exchange down to one
  audience and only the scopes the next call needs;
* service tokens: client credentials (used only to send account-link invites);
* client authentication: private_key_jwt (RFC 7523) in production, client_secret_basic in dev.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass

import httpx
import jwt
import structlog

from ..db import Database
from .vault import Keyring

log = structlog.get_logger()

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


class TokenError(Exception):
    """The authorization server refused; for a user token this usually means the link is gone."""


class NotLinked(TokenError):
    pass


@dataclass
class _Cached:
    token: str
    expires_at: float


class TokenService:
    def __init__(self, *, http: httpx.AsyncClient, db: Database, keyring: Keyring, token_endpoint: str, client_id: str,
                 client_auth: str, client_secret: str | None = None, client_key_pem: str | None = None,
                 client_key_id: str | None = None, assertion_audience: str | None = None) -> None:
        self._http, self._db, self._keyring = http, db, keyring
        self._endpoint, self._client_id, self._auth = token_endpoint, client_id, client_auth
        self._secret, self._key_pem, self._key_id = client_secret, client_key_pem, client_key_id
        self._assertion_aud = assertion_audience or token_endpoint
        self._cache: dict[tuple[str, str, str], _Cached] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._ec: bool | None = None

    # ---- client authentication -------------------------------------------------------------

    def _client_auth(self) -> tuple[dict[str, str], httpx.BasicAuth | None]:
        if self._auth == "client_secret_basic":
            return {}, httpx.BasicAuth(self._client_id, self._secret or "")
        if self._key_pem is None:
            raise ValueError("client_key_pem is required for private_key_jwt")
        now = int(time.time())
        assertion = jwt.encode(
            {"iss": self._client_id, "sub": self._client_id, "aud": self._assertion_aud, "jti": uuid.uuid4().hex,
             "iat": now, "exp": now + 60},
            self._key_pem, algorithm="ES256" if self._is_ec() else "RS256",
            headers={"kid": self._key_id} if self._key_id else None)
        return {"client_id": self._client_id,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion}, None

    def _is_ec(self) -> bool:
        if self._ec is None:
            from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            self._ec = isinstance(load_pem_private_key((self._key_pem or "").encode(), None), EllipticCurvePrivateKey)
        return self._ec

    async def _post(self, form: dict[str, str]) -> dict:
        extra, basic = self._client_auth()
        resp = await self._http.post(self._endpoint, data={**form, **extra}, auth=basic or httpx.USE_CLIENT_DEFAULT,
                                     headers={"Accept": "application/json"})
        body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
        if resp.status_code != 200:
            raise TokenError(f"{form.get('grant_type')}: HTTP {resp.status_code} {body.get('error', '')}: {body.get('error_description', '')}")
        return body

    # ---- grants ----------------------------------------------------------------------------

    async def exchange_code(self, code: str, verifier: str, redirect_uri: str) -> dict:
        return await self._post({"grant_type": "authorization_code", "code": code, "code_verifier": verifier,
                                 "redirect_uri": redirect_uri})

    async def service_token(self, scope: str) -> str:
        key = ("<service>", "", scope)
        if (c := self._cache.get(key)) and c.expires_at > time.time():
            return c.token
        body = await self._post({"grant_type": "client_credentials", "scope": scope})
        self._cache[key] = _Cached(body["access_token"], time.time() + int(body.get("expires_in", 60)) - 30)
        return body["access_token"]

    async def user_token(self, subject: str, audience: str, scope: str) -> str:
        """An access token for subject, valid only at audience, carrying only scope."""
        key = (subject, audience, scope)
        if (c := self._cache.get(key)) and c.expires_at > time.time():
            return c.token
        lock = self._locks.setdefault(subject, asyncio.Lock())
        async with lock:
            if (c := self._cache.get(key)) and c.expires_at > time.time():
                return c.token
            base = await self._refresh(subject)
            body = await self._post({
                "grant_type": TOKEN_EXCHANGE, "subject_token": base, "subject_token_type": ACCESS_TOKEN_TYPE,
                "requested_token_type": ACCESS_TOKEN_TYPE, "audience": audience, "scope": scope,
            })
            token = body["access_token"]
            self._cache[key] = _Cached(token, time.time() + int(body.get("expires_in", 60)) - 30)
            return token

    async def _refresh(self, subject: str) -> str:
        base_key = (subject, "<base>", "")
        if (c := self._cache.get(base_key)) and c.expires_at > time.time():
            return c.token
        async with self._db.refresh_token_lock(subject) as conn:
            sealed = await Database.read_sealed(conn, subject)
            if sealed is None:
                raise NotLinked(subject)
            refresh = self._keyring.open(sealed, subject)
            try:
                body = await self._post({"grant_type": "refresh_token", "refresh_token": refresh})
            except TokenError as e:
                if "invalid_grant" in str(e):
                    log.warning("refresh token rejected; user must relink", subject=subject)
                    raise NotLinked(subject) from e
                raise
            new_refresh = body.get("refresh_token")
            if new_refresh and new_refresh != refresh:  # rotation
                await Database.write_sealed(conn, subject, self._keyring.seal(new_refresh, subject), self._keyring.active)
        self._cache[base_key] = _Cached(body["access_token"], time.time() + int(body.get("expires_in", 60)) - 30)
        return body["access_token"]

    def forget(self, subject: str) -> None:
        for k in [k for k in self._cache if k[0] == subject]:
            del self._cache[k]
