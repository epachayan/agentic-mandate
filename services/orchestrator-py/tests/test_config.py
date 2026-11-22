"""Production start-up refusals for delegation settings (production refuses insecure settings, CX-1 reviews)."""

from __future__ import annotations

import base64

import pytest

from mandate_orchestrator.config import Settings

BASE = {
    "database_url": "postgresql://x/y", "oidc_issuer": "https://id/realms/m", "oidc_token_endpoint": "https://id/t",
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
