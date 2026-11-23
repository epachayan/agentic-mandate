"""Production start-up refusals for delegation settings (production refuses insecure settings, CX-1 reviews)."""

from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest

from mandate_orchestrator.config import Settings, load, load_migration_database_url

BASE = {
    "database_url": "postgresql://x/y?sslmode=verify-full", "nats_url": "tls://nats:4222",
    "nats_creds_file": "/n.creds", "oidc_issuer": "https://id/realms/m", "oidc_token_endpoint": "https://id/t",
    "oidc_authorize_endpoint": "https://id/a", "oidc_jwks_url": "https://id/j", "link_redirect_uri": "https://a/cb",
    "public_base_url": "https://agent.example", "link_ticket_key": base64.b64encode(b"k" * 32).decode(),
    "vault_keys": "k1:" + base64.b64encode(b"v" * 32).decode(), "vault_active": "k1", "gateway_url": "https://gw",
    "bank_url": "https://bank", "client_key_pem": "pem", "trust_url": "https://trust",
}


def settings(monkeypatch: pytest.MonkeyPatch, **kw: object) -> Settings:
    monkeypatch.delenv("DELEGATION_MODE", raising=False)
    return Settings(**{**BASE, **kw})


def test_production_refuses_an_unset_delegation_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """CXR-21: unset DELEGATION_MODE must not silently mean observe in production or staging."""
    for env in ("production", "staging"):
        with pytest.raises(ValueError, match="DELEGATION_MODE"):
            settings(monkeypatch, env=env)
    assert settings(monkeypatch, env="production", DELEGATION_MODE="enforce").delegation_mode == "enforce"
    assert settings(monkeypatch, env="dev").delegation_mode == "observe"  # dev keeps the rollout default


def test_production_still_refuses_off(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="off"):
        settings(monkeypatch, env="production", DELEGATION_MODE="off")


INSECURE = [
    ({"oidc_issuer": "http://id/realms/m"}, "MANDATE_OIDC_ISSUER must be an https"),
    ({"oidc_token_endpoint": "http://id/t"}, "MANDATE_OIDC_TOKEN_ENDPOINT must be an https"),
    ({"oidc_authorize_endpoint": "http://id/a"}, "MANDATE_OIDC_AUTHORIZE_ENDPOINT must be an https"),
    ({"oidc_jwks_url": "http://id/j"}, "MANDATE_OIDC_JWKS_URL must be an https"),
    ({"link_redirect_uri": "http://a/cb"}, "MANDATE_LINK_REDIRECT_URI must be an https"),
    ({"gateway_url": "http://gw"}, "MANDATE_GATEWAY_URL must be an https"),
    ({"bank_url": "https://"}, "MANDATE_BANK_URL must be an https"),
    ({"database_url": "postgresql://x/y"}, "MANDATE_DATABASE_URL must set sslmode=verify-full"),
    ({"database_url": "postgresql://x/y?sslmode=require"}, "MANDATE_DATABASE_URL must set sslmode=verify-full"),
    ({"database_url": "host=x sslmode=disable"}, "MANDATE_DATABASE_URL must set sslmode=verify-full"),
    ({"database_url": "postgresql://x/y?sslmode=verify-full&sslmode=prefer"}, "MANDATE_DATABASE_URL must set sslmode"),
    ({"database_url": "host=x sslmode"}, "MANDATE_DATABASE_URL: not a valid connection string"),
    ({"nats_url": "nats://nats:4222"}, "MANDATE_NATS_URL must use tls://"),
    ({"nats_url": "tls://a:4222,nats://b:4222"}, "MANDATE_NATS_URL must use tls://"),
    ({"nats_creds_file": None}, "MANDATE_NATS_CREDS_FILE is required"),
]


@pytest.mark.parametrize("env", ["production", "staging"])
@pytest.mark.parametrize(("override", "message"), INSECURE)
def test_strict_environments_refuse_plaintext_transport(
    monkeypatch: pytest.MonkeyPatch, env: str, override: dict[str, object], message: str
) -> None:
    """ADR D33: production and staging refuse http endpoints, plaintext Postgres and NATS."""
    with pytest.raises(ValueError, match=message):
        settings(monkeypatch, env=env, DELEGATION_MODE="enforce", **override)


@pytest.mark.parametrize("env", ["production", "staging"])
def test_strict_environments_accept_secure_transport(monkeypatch: pytest.MonkeyPatch, env: str) -> None:
    settings(monkeypatch, env=env, DELEGATION_MODE="enforce", database_url="host=x dbname=y sslmode=verify-ca")


@pytest.mark.parametrize("env", ["dev", "test"])
def test_dev_and_test_allow_plaintext_transport(monkeypatch: pytest.MonkeyPatch, env: str) -> None:
    """The e2e journey runs the orchestrator in dev with plaintext Postgres, NATS and http Keycloak."""
    settings(
        monkeypatch, env=env, database_url="postgresql://x/y", nats_url="nats://nats:4222", nats_creds_file=None,
        oidc_issuer="http://id/realms/m", oidc_token_endpoint="http://id/t", oidc_authorize_endpoint="http://id/a",
        oidc_jwks_url="http://id/j", link_redirect_uri="http://a/cb", gateway_url="http://gw", bank_url="http://bank",
    )


def test_file_wins_over_the_plain_variable(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """MANDATE_NAME_FILE wins over MANDATE_NAME (module docstring; same rule as the Go services)."""
    for key, value in BASE.items():
        if not key.endswith("_file"):  # a *_FILE path is itself read as a secret file
            monkeypatch.setenv("MANDATE_" + key.upper(), str(value))
    monkeypatch.setenv("MANDATE_ENV", "dev")
    monkeypatch.setenv("MANDATE_CLIENT_KEY_ID", "from-env")
    secret = tmp_path / "kid"
    secret.write_text("from-file\n", encoding="utf-8")
    monkeypatch.setenv("MANDATE_CLIENT_KEY_ID_FILE", str(secret))
    assert load().client_key_id == "from-file"


def test_migration_needs_only_a_verified_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    """The migration Job has only the database secret; outside dev and test the URL must verify the server."""
    for key in [k for k in os.environ if k.startswith("MANDATE_")]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("MANDATE_DATABASE_URL", "postgresql://db/orch?sslmode=verify-full")
    assert load_migration_database_url().endswith("verify-full")  # production by default, nothing else needed
    monkeypatch.setenv("MANDATE_DATABASE_URL", "postgresql://db/orch")
    for env in ("production", "staging"):
        monkeypatch.setenv("MANDATE_ENV", env)
        with pytest.raises(ValueError, match="must set sslmode=verify-full"):
            load_migration_database_url()
    monkeypatch.setenv("MANDATE_ENV", "dev")
    assert load_migration_database_url() == "postgresql://db/orch"
    monkeypatch.setenv("MANDATE_ENV", "prod")
    with pytest.raises(ValueError, match="MANDATE_ENV must be"):
        load_migration_database_url()
    monkeypatch.setenv("MANDATE_ENV", "dev")
    monkeypatch.delenv("MANDATE_DATABASE_URL")
    with pytest.raises(ValueError, match="MANDATE_DATABASE_URL is required"):
        load_migration_database_url()


@pytest.mark.parametrize(
    ("env", "override", "message"),
    [
        ("production", {"trust_url": "https://"}, "MANDATE_TRUST_URL"),
        ("staging", {"trust_url": "https://:8443"}, "MANDATE_TRUST_URL"),
        ("production", {"public_base_url": "https://"}, "MANDATE_PUBLIC_BASE_URL must be https"),
        ("production", {"public_base_url": "https:///path"}, "MANDATE_PUBLIC_BASE_URL must be https"),
        ("production", {"gateway_url": "https://:443"}, "MANDATE_GATEWAY_URL must be an https"),
    ],
)
def test_hostless_https_urls_are_refused(
    monkeypatch: pytest.MonkeyPatch, env: str, override: dict[str, object], message: str
) -> None:
    """ADR D33 R4: https checks parse the URL, so a bare "https://" with no host is refused."""
    with pytest.raises(ValueError, match=message):
        settings(monkeypatch, env=env, DELEGATION_MODE="enforce", **override)
