"""Settings from the environment (prefix MANDATE_MCP_). NAME_FILE=/path wins over NAME, as in the other services."""

from __future__ import annotations

import os
from typing import Literal
from urllib.parse import urlsplit

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PREFIX = "MANDATE_MCP_"
READ_SCOPE = "payments:read"


def _https(name: str, url: str) -> None:
    parts = urlsplit(url.strip())
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError(f"{name} must be an https:// URL, not {url!r}")


def _words(value: str) -> frozenset[str]:
    return frozenset(filter(None, (v.strip() for v in value.split(","))))


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix=PREFIX, extra="ignore")

    env: Literal["production", "staging", "dev", "test"] = "production"
    http_host: str = "0.0.0.0"
    http_port: int = 8080

    # The public address of the MCP endpoint: the resource identifier clients see (RFC 9728).
    resource_url: str
    audience: str = "mandate-mcp"  # what a client's token must be issued for
    # Keycloak clients that may call, registered by hand. Comma-separated.
    allowed_clients: str = ""
    # Browser origins that may call. Comma-separated; empty refuses every request that has an Origin.
    allowed_origins: str = ""

    oidc_issuer: str
    oidc_token_endpoint: str
    oidc_jwks_url: str
    client_id: str = "mandate-mcp"
    client_auth: Literal["private_key_jwt", "client_secret_basic"] = "private_key_jwt"
    client_secret: str | None = None
    client_key_pem: str | None = None
    client_key_id: str | None = None

    bank_url: str
    bank_audience: str = "bank-agent"
    bank_scope: str = READ_SCOPE
    bank_spiffe_id: str = "spiffe://mandate.internal/ns/mandate/sa/bank-agent"
    svid_cert_file: str = "/run/spiffe/svid.pem"
    svid_key_file: str = "/run/spiffe/svid_key.pem"
    svid_bundle_file: str = "/run/spiffe/bundle.pem"

    @property
    def clients(self) -> frozenset[str]:
        return _words(self.allowed_clients)

    @property
    def origins(self) -> frozenset[str]:
        return _words(self.allowed_origins)

    @model_validator(mode="after")
    def _check(self) -> Settings:
        # In every environment: this service must not be able to ask for a token that can pay (ADR D39).
        if self.bank_scope != READ_SCOPE:
            raise ValueError(f"{PREFIX}BANK_SCOPE must be {READ_SCOPE}, not {self.bank_scope!r}")
        if not self.audience.strip() or self.audience == self.bank_audience:
            raise ValueError(f"{PREFIX}AUDIENCE must be set and differ from the bank agent's")
        if not self.clients:
            raise ValueError(f"{PREFIX}ALLOWED_CLIENTS must name at least one client")
        if self.client_id in self.clients:
            raise ValueError(f"{PREFIX}ALLOWED_CLIENTS must not name this server's own client")
        _https(f"{PREFIX}BANK_URL", self.bank_url)  # mTLS only: there is no plaintext mode
        if self.client_auth == "private_key_jwt" and not self.client_key_pem:
            raise ValueError(f"{PREFIX}CLIENT_KEY_PEM is required for private_key_jwt")
        if self.client_auth == "client_secret_basic" and not self.client_secret:
            raise ValueError(f"{PREFIX}CLIENT_SECRET is required for client_secret_basic")
        if self.env in ("production", "staging"):
            if self.client_auth != "private_key_jwt":
                raise ValueError(f"{self.env} requires private_key_jwt client authentication")
            for name in ("resource_url", "oidc_issuer", "oidc_token_endpoint", "oidc_jwks_url"):
                _https(PREFIX + name.upper(), getattr(self, name))
            for origin in self.origins:
                _https(f"{PREFIX}ALLOWED_ORIGINS", origin)
        return self


def load() -> Settings:
    for key, value in list(os.environ.items()):
        if key.startswith(PREFIX) and key.endswith("_FILE") and not key.startswith(PREFIX + "SVID_"):
            with open(value, encoding="utf-8") as f:
                os.environ[key.removesuffix("_FILE")] = f.read().rstrip("\r\n")
    return Settings()  # type: ignore[call-arg]
