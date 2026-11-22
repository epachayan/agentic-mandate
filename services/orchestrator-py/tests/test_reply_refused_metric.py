"""ADR D24 addendum: a reply the enforcing gateway refuses is counted, so an operator can alert on a
silent failure (the user gets no reply during a trust authority outage)."""

from __future__ import annotations

import pytest

from mandate_orchestrator.clients.base import Problem
from mandate_orchestrator.graph import notifications
from mandate_orchestrator.graph.notifications import REPLIES_REFUSED, send_notification


class _Gateway:
    def __init__(self, error: Exception | None) -> None:
        self.error, self.sent = error, 0

    async def notify(self, token, idem, text, channels, subject=None, **kw):
        if self.error is not None:
            raise self.error
        self.sent += 1


class _Deps:
    def __init__(self, gateway: _Gateway) -> None:
        self.gateway = gateway


def _count(reason: str) -> float:
    return REPLIES_REFUSED.labels(reason=reason)._value.get()


async def test_a_refused_reply_is_counted_by_reason():
    before = _count("delegation_missing")
    gw = _Gateway(Problem(403, "https://errors.mandate.internal/delegation_missing", "missing"))
    assert await send_notification(_Deps(gw), "tok", "run_1:result", "hi", ["whatsapp"]) is False
    assert _count("delegation_missing") == before + 1
    before_revoked = _count("delegation_revoked")
    gw = _Gateway(Problem(403, "https://errors.mandate.internal/delegation_revoked", "revoked"))
    assert await send_notification(_Deps(gw), "tok", "run_2:result", "hi", ["whatsapp"]) is False
    assert _count("delegation_revoked") == before_revoked + 1


async def test_a_sent_reply_or_another_error_is_not_counted():
    before = _count("delegation_missing")
    gw = _Gateway(None)
    assert await send_notification(_Deps(gw), "tok", "run_3:result", "hi", ["whatsapp"]) is True and gw.sent == 1
    with pytest.raises(Problem):
        await send_notification(_Deps(_Gateway(Problem(403, "https://errors.mandate.internal/agent_not_allowed", "no"))), "tok", "run_4", "hi", ["whatsapp"])
    assert _count("delegation_missing") == before
    assert "agent_not_allowed" not in {s.labels.get("reason") for m in REPLIES_REFUSED.collect() for s in m.samples}


def test_the_counter_is_registered_under_its_documented_name():
    assert notifications.REPLIES_REFUSED._name == "mandate_orchestrator_replies_refused"
