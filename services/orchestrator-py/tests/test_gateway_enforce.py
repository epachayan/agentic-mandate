"""PLAN risk 9 (CX-3): the gateway enforces delegations on notify:send too.

When the run has no certificate (trust authority down in enforce) or there is no run at all (an
unsupported message), the gateway refuses the reply with 403 delegation_*. The orchestrator then
ends without the reply and logs the reason; it does not retry forever or crash the dispatcher.
Other gateway errors are still raised.
"""

from __future__ import annotations

import pytest

from mandate_orchestrator.clients.base import Problem, Transient

from .fakes import TYPE_MESSAGE, WA, bescom_mail, event, inbound
from .test_delegation import RUN, HeaderGateway, World

MISSING = Problem(403, "https://errors.mandate.internal/delegation_missing", "the delegation does not authorise this call (missing)")


class EnforcingGateway(HeaderGateway):
    """Refuses every run call without a delegation, as the gateway does in enforce."""

    def __init__(self, other: Problem | None = None) -> None:
        super().__init__()
        self.refused: list[str] = []
        self.other = other

    def _check(self, op: str, delegation: str | None) -> None:
        if self.other is not None:
            raise self.other
        if not delegation:
            self.refused.append(op)
            raise MISSING

    async def search_mail(self, token, query, limit=10, delegation=None):
        self._check("search_mail", delegation)
        return await super().search_mail(token, query, limit, delegation)

    async def create_approval(self, token, idem, correlation_id, intent, display, ttl, delegation=None):
        self._check("create_approval", delegation)
        return await super().create_approval(token, idem, correlation_id, intent, display, ttl, delegation)

    async def notify(self, token, idem, text, channels, email_subject=None, delegation=None):
        self._check("notify", delegation)
        return await super().notify(token, idem, text, channels, email_subject, delegation)


def world(gateway: EnforcingGateway) -> World:
    w = World(mode="enforce")
    w.gateway = gateway
    w.deps.gateway = gateway
    return w


async def test_trust_outage_with_an_enforcing_gateway_ends_the_run_without_the_reply():
    w = world(EnforcingGateway())
    w.trust.fail = Transient("connection refused")
    w.gateway.mail = [bescom_mail("2,450.00")]
    await w.d.handle(inbound("please pay my BESCOM bill"))  # must not raise
    s = await w.state()
    assert s["outcome"] == "trust_unavailable"
    assert w.gateway.refused == ["notify"] and w.gateway.notifications == {}
    assert w.bank.headers == [] and w.bank.submit_calls == []


async def test_a_run_with_a_certificate_still_replies_through_an_enforcing_gateway():
    w = world(EnforcingGateway())
    await w.d.handle(inbound("hello"))
    s = await w.state()
    assert s["outcome"] == "help"
    assert w.gateway.refused == [] and f"{RUN}:reply" in w.gateway.notifications


async def test_an_unsupported_message_reply_refused_by_the_gateway_is_logged_not_raised():
    w = world(EnforcingGateway())
    raw = event(TYPE_MESSAGE, {"channel": "whatsapp", "message_id": "wamid.img1", "wa_id": WA, "kind": "unsupported",
                               "received_at": "2026-11-07T10:00:00Z"}, "evt_img_1")
    await w.d.handle(raw)  # must not raise: there is no run, so no delegation
    assert w.gateway.refused == ["notify"]


async def test_other_gateway_errors_are_still_raised():
    w = world(EnforcingGateway(other=Problem(403, "https://errors.mandate.internal/subject_mismatch")))
    with pytest.raises(Problem):
        await w.d.handle(inbound("hello"))
