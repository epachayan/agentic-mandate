"""CXR-09: a retried payment-certificate request never reuses an idempotency key with another body."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from mandate_orchestrator.clients.base import Problem
from mandate_orchestrator.graph import delegation as dlg

from .fakes import SUB, FakeTokens
from .test_delegation import RUN, Clock, FakeTrust


class StrictTrust(FakeTrust):
    """Adds the real trust authority's rule: one key, one body (idempotency_key_reused otherwise)."""

    def __init__(self, clock: Clock) -> None:
        super().__init__(clock)
        self.bodies: dict[str, tuple] = {}

    async def issue_payment(self, token, idem, parent_certificate, payee_id, currency, max_amount_minor, ttl):
        body = (parent_certificate, payee_id, currency, max_amount_minor, ttl)
        if self.bodies.setdefault(idem, body) != body:
            raise Problem(422, "https://errors.mandate.internal/idempotency_key_reused")
        return await super().issue_payment(token, idem, parent_certificate, payee_id, currency, max_amount_minor, ttl)


@pytest.mark.asyncio
async def test_retry_near_parent_expiry_does_not_conflict():
    clock = Clock()
    trust = StrictTrust(clock)
    run = await trust.issue_run("t|x|trust-authority|delegations:issue", "k-run", RUN, ["payments:initiate"], 450, "INR", 10_000_000)
    state = {"run_id": RUN, "subject": SUB,
             "delegation": {"run": dlg._record(run), "scopes": ["payments:initiate"], "pay_n": 0}}
    d = SimpleNamespace(trust=trust, tokens=FakeTokens(), delegation_mode="enforce", now=clock,
                        payment_ttl=600, renew_margin=300, payment_margin=60)
    intent = {"payee_id": "pye_bescom", "currency": "INR", "amount": "2450.00"}

    first = await dlg.ensure_payment(state, d, intent)
    clock.t += 2  # the node is retried before its state was committed: same state, later clock
    second = await dlg.ensure_payment(state, d, intent)  # raised TrustFailure (idempotency_key_reused) before the fix
    assert first["delegation"]["payment"]["header"] and second["delegation"]["payment"]["header"]
    ttls = [p["ttl"] for p in trust.payments]
    assert all(t <= 450 - 5 for t in ttls), ttls  # never beyond the parent


@pytest.mark.asyncio
async def test_retry_with_full_ttl_reuses_the_certificate():
    clock = Clock()
    trust = StrictTrust(clock)
    run = await trust.issue_run("t|x|trust-authority|delegations:issue", "k-run", RUN, ["payments:initiate"], 1800, "INR", 10_000_000)
    state = {"run_id": RUN, "subject": SUB,
             "delegation": {"run": dlg._record(run), "scopes": ["payments:initiate"], "pay_n": 0}}
    d = SimpleNamespace(trust=trust, tokens=FakeTokens(), delegation_mode="enforce", now=clock,
                        payment_ttl=600, renew_margin=300, payment_margin=60)
    intent = {"payee_id": "pye_bescom", "currency": "INR", "amount": "2450.00"}
    await dlg.ensure_payment(state, d, intent)
    clock.t += 2
    await dlg.ensure_payment(state, d, intent)
    assert len(trust.payments) == 1, "a plain retry stays idempotent: one payment certificate"
