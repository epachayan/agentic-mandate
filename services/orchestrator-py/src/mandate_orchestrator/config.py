"""Settings from the environment. Secrets can be supplied as files: NAME_FILE=/path wins over NAME."""

from __future__ import annotations

import base64
import os
from functools import cached_property
from typing import Literal
from urllib.parse import urlsplit

from psycopg.conninfo import conninfo_to_dict
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _read_file_overrides() -> None:
    """MANDATE_NAME_FILE wins over MANDATE_NAME, as the module docstring and the Go services say."""
    for key, value in list(os.environ.items()):
        if key.endswith("_FILE") and key.startswith("MANDATE_"):
            with open(value, encoding="utf-8") as f:
                os.environ[key[: -len("_FILE")]] = f.read().rstrip("\r\n")


def _is_https(url: str | None) -> bool:
    """Whether url parses as https with a host (a bare "https://" is not)."""
    if not url:
        return False
    parts = urlsplit(url.strip())
    return parts.scheme == "https" and bool(parts.hostname)


def _https(name: str, url: str) -> None:
    if not _is_https(url):
        raise ValueError(f"{name} must be an https:// URL, not {url!r}")


def _postgres_verified(name: str, dsn: str) -> None:
    """sslmode must be verify-full or verify-ca; libpq parses the URL or key=value string (ADR D33 R2)."""
    try:
        mode = conninfo_to_dict(dsn).get("sslmode")
    except Exception as e:  # psycopg.ProgrammingError for a malformed string
        raise ValueError(f"{name}: not a valid connection string") from e
    if mode not in ("verify-full", "verify-ca"):
        raise ValueError(f"{name} must set sslmode=verify-full (or verify-ca), not {mode or 'unset'}")


def _nats_secured(url_name: str, urls: str, creds_name: str, creds: str | None) -> None:
    """Every server must be tls:// and a credentials file is required (ADR D33 R3)."""
    servers = [u.strip() for u in urls.split(",") if u.strip()]
    if not servers:
        raise ValueError(f"{url_name} is required")
    for u in servers:
        parts = urlsplit(u)
        if parts.scheme != "tls" or not parts.netloc:
            raise ValueError(f"{url_name} must use tls:// for every server, not {u!r}")
    if not (creds or "").strip():
        raise ValueError(f"{creds_name} is required with {url_name}")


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
    # Comma-separated public suffixes under which a payee's own sender domain may skip the approval
    # prompt (ADR D34). Empty: every emailed bill asks. See graph/rules.py AUTOPAY_SENDER_SUFFIXES.
    autopay_sender_suffixes: str = "in,co.in,gov.in,org.in,net.in,nic.in,ac.in,res.in,gen.in,firm.in,ind.in,com"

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
            if not _is_https(self.trust_url):
                raise ValueError("MANDATE_TRUST_URL (https) is required outside dev and test")
        if self.env == "production":
            if self.svid_mode == "insecure-dev":
                raise ValueError("MANDATE_SVID_MODE=insecure-dev is refused in production")
            if self.client_auth != "private_key_jwt":
                raise ValueError("production requires private_key_jwt client authentication")
            if not _is_https(self.public_base_url):
                raise ValueError("MANDATE_PUBLIC_BASE_URL must be https in production")
        if self.env in ("production", "staging"):
            self._check_transport()
        if self.client_auth == "private_key_jwt" and not self.client_key_pem:
            raise ValueError("MANDATE_CLIENT_KEY_PEM is required for private_key_jwt")
        if self.client_auth == "client_secret_basic" and not self.client_secret:
            raise ValueError("MANDATE_CLIENT_SECRET is required for client_secret_basic")
        if len(base64.b64decode(self.link_ticket_key)) < 32:
            raise ValueError("MANDATE_LINK_TICKET_KEY must decode to at least 32 bytes")
        return self

    def _check_transport(self) -> None:
        """Production and staging refuse plaintext transport (AGENTS.md invariant 6, ADR D33)."""
        for name, url in (
            ("MANDATE_OIDC_ISSUER", self.oidc_issuer),
            ("MANDATE_OIDC_TOKEN_ENDPOINT", self.oidc_token_endpoint),
            ("MANDATE_OIDC_AUTHORIZE_ENDPOINT", self.oidc_authorize_endpoint),
            ("MANDATE_OIDC_JWKS_URL", self.oidc_jwks_url),
            ("MANDATE_LINK_REDIRECT_URI", self.link_redirect_uri),
            ("MANDATE_GATEWAY_URL", self.gateway_url),
            ("MANDATE_BANK_URL", self.bank_url),
        ):
            _https(name, url)
        _postgres_verified("MANDATE_DATABASE_URL", self.database_url)
        _nats_secured("MANDATE_NATS_URL", self.nats_url, "MANDATE_NATS_CREDS_FILE", self.nats_creds_file)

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


def load_migration_database_url() -> str:
    """The migrate command needs only the database URL: the migration Job mounts no other secret, as the
    Go and C# migrate commands read only their connection string (ADR D33). Outside dev and test it must
    still verify the server."""
    _read_file_overrides()
    env = os.environ.get("MANDATE_ENV", "production")
    if env not in ("production", "staging", "dev", "test"):
        raise ValueError(f"MANDATE_ENV must be production, staging, dev or test, not {env!r}")
    url = os.environ.get("MANDATE_DATABASE_URL", "")
    if not url:
        raise ValueError("MANDATE_DATABASE_URL is required")
    if env in ("production", "staging"):
        _postgres_verified("MANDATE_DATABASE_URL", url)
    return url


def load() -> Settings:
    _read_file_overrides()
    return Settings()  # type: ignore[call-arg]
