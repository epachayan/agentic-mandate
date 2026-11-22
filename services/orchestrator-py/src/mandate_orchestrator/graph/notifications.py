"""Sending a reply to the user, and what happens when the gateway refuses it (ADR D24)."""

from __future__ import annotations

from typing import Any

import structlog
from prometheus_client import Counter

from ..clients.base import Problem
from . import delegation as dlg

log = structlog.get_logger()

# PLAN risk 9 / ADR D24: a reply the enforcing gateway refuses is dropped. The user gets nothing,
# so operators alert on this counter (docs/operations.md, "Replies refused by the gateway").
REPLIES_REFUSED = Counter("mandate_orchestrator_replies_refused_total",
                          "Replies the gateway refused for lack of an accepted delegation", ["reason"])


def refused_by_gateway(e: Problem) -> bool:
    """The gateway enforces delegations and this call had none it accepts (contracts/delegation.md)."""
    return e.status == 403 and e.kind.startswith("delegation_")


async def send_notification(d: Any, token: str, idem: str, text: str, channels: list[str], subject: str | None = None,
                            header: str | None = None) -> bool:
    """Notify the user. PLAN risk 9: when the gateway enforces and refuses the delegation (for example
    the trust authority was down, so the run has no certificate), the reply cannot be sent; the run
    ends without it and the reason is logged. Any other failure is raised as before."""
    try:
        await d.gateway.notify(token, idem, text, channels, subject, **dlg.delegation_headers(header))
        return True
    except Problem as e:
        if not refused_by_gateway(e):
            raise
        log.warning("reply not sent: the gateway refused the delegation", idempotency_key=idem, reason=e.kind, detail=e.detail)
        REPLIES_REFUSED.labels(reason=e.kind).inc()
        return False
