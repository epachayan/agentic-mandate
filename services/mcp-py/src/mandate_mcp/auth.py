"""Checks the access token of an MCP client: contracts/tokens.md section 1, with this server's audience."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx
import jwt

ALGORITHMS = ("RS256", "PS256", "ES256")
LEEWAY = 30
KEYS_TTL = 600
KEYS_RETRY = 30  # an unknown key id asks for the keys again at most this often


class InvalidTokenError(Exception):
    """The token is not accepted. The text is for the log, never for the caller."""


class KeysUnavailableError(Exception):
    """The authorization server's keys cannot be read, so nothing can be verified."""


@dataclass(frozen=True)
class Caller:
    """The user a client acts for."""

    subject: str
    client: str
    scopes: frozenset[str]
    token: str


class KeySet:
    """The authorization server's signing keys, cached."""

    def __init__(self, http: httpx.AsyncClient, url: str, clock: Callable[[], float] = time.monotonic) -> None:
        self._http, self._url, self._clock = http, url, clock
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched = float("-inf")
        self._lock = asyncio.Lock()

    async def get(self, kid: str) -> jwt.PyJWK:
        async with self._lock:
            age = self._clock() - self._fetched
            if age > KEYS_TTL or (kid not in self._keys and age > KEYS_RETRY):
                await self._fetch()
        if kid not in self._keys:
            raise InvalidTokenError("unknown signing key")
        return self._keys[kid]

    async def load(self) -> None:
        """Fetches the keys unless some are held already (readiness)."""
        async with self._lock:
            if not self._keys:
                await self._fetch()

    async def _fetch(self) -> None:
        try:
            resp = await self._http.get(self._url)
            resp.raise_for_status()
            entries = resp.json()["keys"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            raise KeysUnavailableError(str(e)) from e
        keys = {}
        for entry in entries:
            if entry.get("use", "sig") == "sig" and entry.get("alg") in ALGORITHMS and "kid" in entry:
                keys[entry["kid"]] = jwt.PyJWK(entry)
        self._keys, self._fetched = keys, self._clock()


class TokenVerifier:
    """Accepts only tokens issued to an allowed client, for this server, about a user."""

    def __init__(self, keys: KeySet, *, issuer: str, audience: str, clients: frozenset[str]) -> None:
        self._keys, self._issuer, self._audience, self._clients = keys, issuer, audience, clients

    async def verify(self, token: str) -> Caller:
        try:
            header = jwt.get_unverified_header(token)
            if header.get("typ") not in ("JWT", "at+jwt"):
                raise InvalidTokenError("typ")
            key = await self._keys.get(str(header.get("kid")))
            # The key's own algorithm, not the header's: the header is the attacker's to choose.
            claims: dict[str, Any] = jwt.decode(token, key, algorithms=[key.algorithm_name], audience=self._audience, issuer=self._issuer,
                                                leeway=LEEWAY, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except jwt.PyJWTError as e:
            raise InvalidTokenError(str(e)) from e
        subject, client, scope = claims["sub"], claims.get("azp"), claims.get("scope", "")
        if not isinstance(subject, str) or not subject:
            raise InvalidTokenError("sub")
        if not isinstance(client, str) or client not in self._clients:
            raise InvalidTokenError(f"client {client!r} is not allowed")
        if not isinstance(scope, str):
            raise InvalidTokenError("scope")
        return Caller(subject, client, frozenset(scope.split()), token)
