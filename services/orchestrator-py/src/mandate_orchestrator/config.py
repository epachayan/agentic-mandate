"""Settings from the environment. Secrets can be supplied as files: NAME_FILE=/path wins over NAME."""

from __future__ import annotations

import base64
import os
from functools import cached_property
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _read_file_overrides() -> None:
    for key, value in list(os.environ.items()):
        if key.endswith("_FILE") and key.startswith("MANDATE_"):
            with open(value, encoding="utf-8") as f:
                os.environ.setdefault(key[: -len("_FILE")], f.read().rstrip("\r\n"))


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="MANDATE_", extra="ignore")

    env: Literal["production", "staging", "dev", "test"] = "production"
    http_host: str = "0.0.0.0"
    http_port: int = 8080

    database_url: str
    db_pool_max: int = 20
    nats_url: str = "nats://nats:4222"
    nats_creds_file: str | None = None
    max_concurrency: int = 32

    # OAuth 2.1 / OIDC (Keycloak realm)
    oidc_issuer: str
    oidc_token_endpoint: str
    oidc_authorize_endpoint: str
    oidc_jwks_url: str
    client_id: str = "mandate-agent"
    client_auth: Literal["private_key_jwt", "client_secret_basic"] = "private_key_jwt"
    client_secret: str | None = None
    client_key_pem: str | None = None
    client_key_id: str | None = None
    link_redirect_uri: str
    public_base_url: str  # e.g. https://agent.mandate.example (serves /link/*)
    link_ticket_key: str  # base64, >= 32 bytes; HMAC key for link tickets

    # Token vault (refresh tokens at rest)
    vault_keys: str  # "id:base64,id2:base64"
    vault_active: str

    # Downstream services (SPIFFE mTLS)
    gateway_url: str
    bank_url: str
    svid_mode: Literal["files", "insecure-dev"] = "files"
    svid_cert_file: str = "/run/spiffe/svid.pem"
    svid_key_file: str = "/run/spiffe/svid_key.pem"
    svid_bundle_file: str = "/run/spiffe/bundle.pem"
    gateway_spiffe_id: str = "spiffe://mandate.internal/ns/mandate/sa/gateway"
    bank_spiffe_id: str = "spiffe://mandate.internal/ns/mandate/sa/bank-agent"

    # LLM (extraction and intent classification only)
    llm_provider: Literal["anthropic"] = "anthropic"
    llm_model: str = "claude-sonnet-4-5"
    llm_timeout_seconds: float = 30.0
    llm_base_url: str | None = None  # e.g. a regional endpoint or an egress proxy
    anthropic_api_key: str | None = Field(default=None, validation_alias="ANTHROPIC_API_KEY")

    approval_ttl_seconds: int = 900
    mail_lookback_days: int = 45

    # Agent Trust Layer (contracts/delegation.md). DELEGATION_MODE is the only source of the mode.
    delegation_mode: Literal["off", "observe", "enforce"] = Field(default="observe", validation_alias="DELEGATION_MODE")
    trust_url: str | None = None
    trust_spiffe_id: str = "spiffe://mandate.internal/ns/mandate/sa/trust-authority"
    run_currency: str = "INR"
    run_max_amount_minor: int = 10_000_000  # the run's ceiling (ADR D16): configuration, never model output
    delegation_renew_margin_seconds: int = 300

    @model_validator(mode="after")
    def _check(self) -> Settings:
        if self.env in ("production", "staging"):
            if "delegation_mode" not in self.model_fields_set:  # CXR-21: never a silent observe default
                raise ValueError("DELEGATION_MODE must be set (observe or enforce) outside dev and test")
            if self.delegation_mode == "off":
                raise ValueError("DELEGATION_MODE=off is refused outside dev and test")
            if not self.trust_url or not self.trust_url.startswith("https://"):
                raise ValueError("MANDATE_TRUST_URL (https) is required outside dev and test")
        if self.env == "production":
            if self.svid_mode == "insecure-dev":
                raise ValueError("MANDATE_SVID_MODE=insecure-dev is refused in production")
            if self.client_auth != "private_key_jwt":
                raise ValueError("production requires private_key_jwt client authentication")
            if not self.public_base_url.startswith("https://"):
                raise ValueError("MANDATE_PUBLIC_BASE_URL must be https in production")
        if self.client_auth == "private_key_jwt" and not self.client_key_pem:
            raise ValueError("MANDATE_CLIENT_KEY_PEM is required for private_key_jwt")
        if self.client_auth == "client_secret_basic" and not self.client_secret:
            raise ValueError("MANDATE_CLIENT_SECRET is required for client_secret_basic")
        if len(base64.b64decode(self.link_ticket_key)) < 32:
            raise ValueError("MANDATE_LINK_TICKET_KEY must decode to at least 32 bytes")
        return self

    @property
    def effective_delegation_mode(self) -> str:
        """dev/test without a trust authority run as off (start-up logs it)."""
        return self.delegation_mode if self.trust_url else "off"

    @cached_property
    def vault_keyring(self) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        for entry in filter(None, (e.strip() for e in self.vault_keys.split(","))):
            kid, _, b64 = entry.partition(":")
            out[kid] = base64.b64decode(b64)
        return out


def load() -> Settings:
    _read_file_overrides()
    return Settings()  # type: ignore[call-arg]
