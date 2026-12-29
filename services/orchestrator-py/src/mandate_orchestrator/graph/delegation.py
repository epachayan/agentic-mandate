"""The orchestrator as a client of the trust authority (contracts/delegation.md, ADRs D15 to D19).

A run gets a run agent certificate right after its intent is classified, a payment sub-agent
certificate once the payment intent has been validated by code, a renewal when a long wait leaves
too little time, and a revocation at its terminal state. Every call is idempotent per run, so a
retried or redelivered node never asks for a second certificate.

Modes (DELEGATION_MODE): off - nothing happens and no header is sent; observe - certificates are
requested, but a trust authority failure only drops the header; enforce - such a failure ends the
run with no side effect.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import structlog

from ..clients.base import Problem, Transient
from . import rules

log = structlog.get_logger()

TRUST_AUDIENCE = "trust-authority"


class TrustFailure(Exception):
    """The trust authority could not give the run a certificate it needs."""


def active(d: Any) -> bool:
    return getattr(d, "trust", None) is not None and getattr(d, "delegation_mode", "off") != "off"


def enforcing(d: Any) -> bool:
    return active(d) and d.delegation_mode == "enforce"


def run_header(state: Mapping[str, Any]) -> str | None:
    return ((state.get("delegation") or {}).get("run") or {}).get("header")


def payment_header(state: Mapping[str, Any]) -> str | None:
    return ((state.get("delegation") or {}).get("payment") or {}).get("header")


def delegation_headers(header: str | None) -> dict[str, str]:
    """Keyword arguments for a client call: the header only when there is one."""
    return {"delegation": header} if header else {}


def _not_after(cert: dict | None) -> float:
    if not cert or not cert.get("not_after"):
        return 0.0
    return datetime.fromisoformat(cert["not_after"].replace("Z", "+00:00")).replace(tzinfo=UTC).timestamp()


def _record(body: dict) -> dict:
    return {"serial": body["serial"], "header": body["header"], "certificate": body["certificate"], "not_after": body["not_after"]}


async def _call(d: Any, what: str, run_id: str, fn) -> dict | None:
    """Run fn; map trust failures to the mode: enforce raises TrustFailure, observe returns None."""
    try:
        return await fn()
    except (Transient, Problem) as e:
        log.warning("trust authority call failed", what=what, run_id=run_id, error=str(e), mode=d.delegation_mode)
        if enforcing(d):
            raise TrustFailure(f"{what}: {e}") from e
        return None


async def start_run(state: Mapping[str, Any], d: Any, intent_kind: object) -> dict:
    """Ensure the run certificate exists (once per run). Returns the state update."""
    if not active(d) or run_header(state):
        return {}
    scopes = list(rules.delegation_scopes(intent_kind))
    money = "payments:initiate" in scopes
    run_id, sub = state["run_id"], state["subject"]

    async def issue() -> dict:
        token = await d.tokens.user_token(sub, TRUST_AUDIENCE, "delegations:issue")
        return await d.trust.issue_run(token, f"{run_id}:delegation:run", run_id, scopes, d.run_ttl,
                                       d.run_currency if money else None, d.run_max_amount_minor if money else None)

    body = await _call(d, "issue run certificate", run_id, issue)
    if body is None:
        return {}
    return {"delegation": {"run": _record(body), "scopes": scopes, "pay_n": 0}}


async def ensure_payment(state: Mapping[str, Any], d: Any, intent: Mapping[str, Any], *, refresh: bool = False) -> dict:
    """Ensure a payment certificate bound to the code-validated intent; on refresh, renew the run
    certificate and re-issue the payment certificate when either is too close to expiry."""
    if not active(d):
        return {}
    deleg = dict(state.get("delegation") or {})
    run = deleg.get("run")
    if not run:
        if enforcing(d):
            raise TrustFailure("no run certificate")
        return {}
    run_id, sub = state["run_id"], state["subject"]
    now = d.now()
    changed = False
    if refresh and _not_after(run) - now < d.renew_margin:
        serial = run["serial"]

        async def renew() -> dict:
            token = await d.tokens.user_token(sub, TRUST_AUDIENCE, "delegations:issue")
            return await d.trust.renew(token, f"{run_id}:delegation:renew:{serial}", serial)

        body = await _call(d, "renew run certificate", run_id, renew)
        if body is None:
            return {}
        run = _record(body)
        deleg["run"] = run
        changed = True
    pay = deleg.get("payment")
    bound = pay and pay.get("payee_id") == intent["payee_id"] and pay.get("amount_minor") == _minor(intent)
    if pay and bound and not changed and _not_after(pay) - now >= d.payment_margin:
        return {"delegation": deleg} if changed else {}
    n = int(deleg.get("pay_n") or 0) + 1
    ttl = int(min(d.payment_ttl, _not_after(run) - now - 5))
    if ttl < 30:
        if enforcing(d):
            raise TrustFailure("run certificate too close to expiry for a payment certificate")
        return {"delegation": deleg} if changed else {}

    # The key must name the whole body (the trust authority refuses one key with two bodies). The TTL is
    # the configured one unless the parent's remaining life clips it; a clipped TTL depends on the clock,
    # so it is part of the key and a retry seconds later is a new request, not a conflict (CXR-09).
    key = f"{run_id}:delegation:payment:{n}" if ttl == d.payment_ttl else f"{run_id}:delegation:payment:{n}:ttl{ttl}"

    async def issue() -> dict:
        token = await d.tokens.user_token(sub, TRUST_AUDIENCE, "delegations:issue")
        return await d.trust.issue_payment(token, key, run["certificate"], intent["payee_id"],
                                           intent["currency"], _minor(intent), ttl)

    body = await _call(d, "issue payment certificate", run_id, issue)
    if body is None:
        return {"delegation": deleg} if changed else {}
    deleg["payment"] = {**_record(body), "payee_id": intent["payee_id"], "amount_minor": _minor(intent)}
    deleg["pay_n"] = n
    return {"delegation": deleg}


async def ensure_notice(state: Mapping[str, Any], d: Any, about: str) -> dict:
    """A certificate for a message sent long after the run started (ADR D35). An expired run certificate
    cannot be renewed, so the run gets a new one from the default scope row, which only allows
    notify:send. `about` names the message, so a retried node asks once. A trust authority failure
    leaves the old header: the gateway then refuses the message and the refusal is counted (ADR D24)."""
    run = (state.get("delegation") or {}).get("run")
    if not active(d) or not run or _not_after(run) - d.now() >= d.payment_margin:
        return {}
    run_id, sub, scopes = state["run_id"], state["subject"], list(rules.DEFAULT_SCOPES)

    async def issue() -> dict:
        token = await d.tokens.user_token(sub, TRUST_AUDIENCE, "delegations:issue")
        return await d.trust.issue_run(token, f"{run_id}:delegation:notice:{about}", run_id, scopes, d.run_ttl, None, None)

    try:
        body = await _call(d, "issue notice certificate", run_id, issue)
    except TrustFailure:
        return {}
    return {"delegation": {"run": _record(body), "scopes": scopes, "pay_n": 0}} if body else {}


async def revoke_run(state: Mapping[str, Any], d: Any, reason: str) -> None:
    """Best effort, idempotent: revoke every certificate of this run at its terminal state."""
    if not active(d) or not run_header(state):
        return
    run_id = state["run_id"]
    try:
        token = await d.tokens.user_token(state["subject"], TRUST_AUDIENCE, "delegations:revoke")
        await d.trust.revoke_run(token, f"{run_id}:delegation:revoke", run_id, reason)
    except Exception as e:
        log.warning("revoking run certificates failed", run_id=run_id, error=str(e))


def _minor(intent: Mapping[str, Any]) -> int:
    """The intent's amount ("2450.00") in minor units, as canon.Intent.amount_minor computes it."""
    whole, frac = intent["amount"].split(".")
    return int(whole) * 100 + int(frac)
