"""The nodes of the pay-a-bill graph (see builder.py for how they connect). Each node reads the run
state, calls services with idempotency keys derived from the run id, and returns a state update or a
Command that names the next node."""

from __future__ import annotations

from typing import Any

import structlog
from langgraph.runtime import Runtime
from langgraph.types import Command, interrupt

from .. import canon
from ..clients.base import Problem
from ..llm import unavailable
from ..security.tokens import NotLinked
from . import delegation as dlg
from . import rules
from .delegation import TrustFailure
from .messages import TRUST_DOWN, outcome_unknown
from .notifications import send_notification
from .state import TERMINAL, UNRESOLVED, Deps, RunState

log = structlog.get_logger()


def _end_with(reply: str, outcome: str, **extra: Any) -> Command:
    return Command(update={"reply": reply, "outcome": outcome, **extra}, goto="reply")


async def understand(state: RunState, runtime: Runtime[Deps]) -> Command:
    u = await runtime.context.brain.understand(state["text"])
    # The run certificate is issued here, after classification, with scopes from the fixed table
    # in rules.delegation_scopes: the model's output can pick a row, never add a scope (ADR D15).
    try:
        deleg = await dlg.start_run(state, runtime.context, u.intent)
    except TrustFailure:
        return _end_with(TRUST_DOWN, "trust_unavailable")
    if u.intent == "pay_bill":
        return Command(update={"intent_kind": u.intent, "biller_hint": u.biller_hint, **deleg}, goto="find_bill")
    if u.intent == "payment_status":
        return _end_with("I'll message you here when each payment settles, with a receipt by email. "
                         "Ask me to pay a bill and I'll find it in your inbox.", "status_help", **deleg)
    return _end_with("I can pay bills that arrive in your Gmail, from payees you've registered with your bank. "
                     "Try: \"pay my electricity bill\".", "help", **deleg)


async def find_bill(state: RunState, runtime: Runtime[Deps]) -> Command:
    d = runtime.context
    token = await d.tokens.user_token(state["subject"], "gateway", "mail:read")
    term = rules.safe_search_term(state.get("biller_hint"))
    query = f"{term} (bill OR invoice OR due) newer_than:{d.lookback_days}d".strip()
    try:
        hits = await d.gateway.search_mail(token, query, limit=8, **dlg.delegation_headers(dlg.run_header(state)))
    except Problem as p:
        if p.kind == "mail_not_connected":
            url = await d.gateway.connect_google(token, **dlg.delegation_headers(dlg.run_header(state)))
            return _end_with(f"I need read-only access to your Gmail to find bills. Connect it here (valid 10 minutes): {url}",
                             "mail_not_connected")
        raise
    candidates: list[dict[str, Any]] = []
    for hit in hits[:5]:
        msg = await d.gateway.get_mail(token, hit["id"], **dlg.delegation_headers(dlg.run_header(state)))
        ex = await d.brain.extract_bill(msg.get("from", ""), msg.get("subject", ""), msg.get("text", ""))
        amount = rules.normalize_amount(ex.amount_text)
        if not ex.is_bill or not ex.biller_name or amount is None:
            continue
        if not rules.amount_appears_in(amount, msg.get("text", "") + " " + msg.get("subject", "")):
            log.warning("extracted amount not printed in email; discarding", run_id=state["run_id"], message_id=hit["id"])
            continue
        # The currency is read from the amount text in code, never defaulted (ADR D31).
        currency = rules.currency_of(ex.amount_text)
        if currency is None or (ex.currency and ex.currency.upper() != currency):
            log.warning("bill currency missing or ambiguous; discarding", run_id=state["run_id"], message_id=hit["id"])
            continue
        candidates.append({"message_id": hit["id"], "from": msg.get("from", ""), "subject": msg.get("subject", ""),
                           "received_at": msg.get("received_at", ""), "biller_name": ex.biller_name, "amount": amount,
                           "currency": currency, "due_date": ex.due_date, "period": ex.billing_period,
                           "extraction_claim": ex.claim or unavailable("not_supplied")})
    if not candidates:
        return _end_with("I couldn't find a recent bill in your inbox. Forward it to your Gmail or tell me which biller.", "no_bill")
    candidates.sort(key=lambda c: c["received_at"], reverse=True)
    return Command(update={"bill": {"candidates": candidates}}, goto="choose_payee")


async def choose_payee(state: RunState, runtime: Runtime[Deps]) -> Command:
    d = runtime.context
    token = await d.tokens.user_token(state["subject"], "bank-agent", "payees:read")
    payees = await d.bank.payees(token, **dlg.delegation_headers(dlg.run_header(state)))
    mandates = await d.bank.mandates(token, **dlg.delegation_headers(dlg.run_header(state)))
    for c in state["bill"]["candidates"]:
        m = rules.match_payee(c["biller_name"], c["from"], payees)
        if m is None:
            continue
        mandate = rules.pick_mandate(mandates, c["currency"])
        if mandate is None:
            return _end_with("You don't have an active payment mandate I can use for this. Set one up in your bank app.", "no_mandate")
        intent = canon.Intent(amount=c["amount"], currency=c["currency"], mandate_id=mandate["mandate_id"],
                              payee_id=m.payee["payee_id"], reference=rules.reference(m.payee["display_name"], c.get("period")),
                              subject=state["subject"])
        intent.validate()
        # The payment sub-agent is bound to the code-validated payee, currency and amount.
        try:
            deleg = await dlg.ensure_payment(state, d, intent.to_dict())
        except TrustFailure:
            return _end_with(TRUST_DOWN, "trust_unavailable")
        bill = {**c, "sender_verified": rules.sender_matches(c["from"], m.payee, d.sender_suffixes)}
        return Command(update={"bill": bill, "payee": m.payee, "mandate_id": mandate["mandate_id"],
                               "intent": intent.to_dict(), "intent_hash": intent.hash(), **deleg}, goto="evaluate")
    names = ", ".join(sorted({c["biller_name"] for c in state["bill"]["candidates"]}))
    return _end_with(f"I found a bill from {names}, but that biller isn't a payee you've registered with your bank. "
                     "For your safety I only pay registered payees - add it in your bank app and ask me again.", "payee_not_registered")


async def evaluate(state: RunState, runtime: Runtime[Deps]) -> Command:
    d = runtime.context
    token = await d.tokens.user_token(state["subject"], "bank-agent", "payments:initiate")
    ev = await d.bank.evaluate(token, state["intent"], **dlg.delegation_headers(dlg.payment_header(state)))
    if ev.get("intent_hash") != state["intent_hash"]:
        raise RuntimeError("bank agent computed a different intent hash")  # contract drift: stop, do not pay
    if ev["allow"] and not (state.get("bill") or {}).get("sender_verified", False):
        # Policy would pay without asking, but the email did not come from the payee's own domain
        # (a forwarded bill, a look-alike or an unknown sender). The orchestrator may add an
        # approval, never remove one (ADR D31).
        ev = {**ev, "reasons": [*ev.get("reasons", []), "sender_not_verified"]}
        return Command(update={"evaluation": ev}, goto="request_approval")
    if ev["allow"]:
        return Command(update={"evaluation": ev}, goto="submit_payment")
    if ev["require_approval"]:
        return Command(update={"evaluation": ev}, goto="request_approval")
    return _end_with(f"I can't make this payment ({', '.join(ev.get('reasons', []))}).", "denied")


async def request_approval(state: RunState, runtime: Runtime[Deps]) -> dict:
    d = runtime.context
    token = await d.tokens.user_token(state["subject"], "gateway", "approvals:request")
    payee = state["payee"]
    a = await d.gateway.create_approval(token, f"{state['run_id']}:approval", state["run_id"], state["intent"],
                                        {"payee_name": payee["display_name"], "masked_account": payee["masked_account"]},
                                        d.approval_ttl, **dlg.delegation_headers(dlg.run_header(state)))
    if a["intent_hash"] != state["intent_hash"]:
        raise RuntimeError("gateway computed a different intent hash")
    return {"approval": {"approval_id": a["approval_id"], "status": "pending", "expires_at": a["expires_at"]}}


async def await_approval(state: RunState) -> Command:
    decided = interrupt({"waiting_for": "approval", "approval_id": state["approval"]["approval_id"]})
    if decided.get("approval_id") != state["approval"]["approval_id"] or decided.get("intent_hash") != state["intent_hash"]:
        raise ValueError("approval event does not belong to this run")
    approval = {**state["approval"], "status": decided["decision"], "assertion": decided.get("assertion")}
    if decided["decision"] == "approved":
        return Command(update={"approval": approval}, goto="submit_payment")
    msg = "Okay, I won't pay it." if decided["decision"] == "rejected" else "The approval request expired, so nothing was paid."
    return Command(update={"approval": approval, "reply": msg, "outcome": decided["decision"]}, goto="reply")


def _after_status(status: str) -> str:
    """The node that handles a payment in this status."""
    if status in TERMINAL:
        return "notify_result"
    return "notify_unresolved" if status == UNRESOLVED else "await_settlement"


def _amount(state: RunState) -> str:
    return rules.format_inr(state["intent"]["amount"]) if state["intent"]["currency"] == "INR" else state["intent"]["amount"]


async def submit_payment(state: RunState, runtime: Runtime[Deps]) -> Command:
    d = runtime.context
    token = await d.tokens.user_token(state["subject"], "bank-agent", "payments:initiate")
    assertion = (state.get("approval") or {}).get("assertion")
    # After a long approval wait: renew the run certificate and re-issue the payment certificate if needed.
    try:
        deleg = await dlg.ensure_payment(state, d, state["intent"], refresh=True)
    except TrustFailure:
        return _end_with(TRUST_DOWN, "trust_unavailable")
    header = dlg.payment_header({**state, **deleg})
    # Evidence only (ADR D36): what extracted this bill, as checkpointed then. A run from before this
    # field existed says so; today's configuration is not claimed for it.
    claim = (state.get("bill") or {}).get("extraction_claim") or unavailable("legacy_checkpoint")
    try:
        _, p = await d.bank.submit(token, f"{state['run_id']}:payment", state["run_id"], state["intent"], assertion, claim, **dlg.delegation_headers(header))
    except Problem as e:
        if e.kind == "approval_required" and not assertion:
            return Command(update={"evaluation": {**state.get("evaluation", {}), "reasons": e.body.get("reasons", [])}},
                           goto="request_approval")
        if e.kind in ("approval_required", "policy_denied"):
            return _end_with(f"The bank agent refused the payment ({', '.join(e.body.get('reasons', []))}).", "denied")
        raise
    if p["intent_hash"] != state["intent_hash"]:
        raise RuntimeError("bank agent recorded a different intent hash")
    payment = {"payment_id": p["payment_id"], "status": p["status"], "receipt": p.get("receipt"), "reason": p.get("reason")}
    return Command(update={"payment": payment, **deleg}, goto=_after_status(p["status"]))


async def await_settlement(state: RunState) -> Command:
    evt = interrupt({"waiting_for": "settlement", "payment_id": state["payment"]["payment_id"]})
    if evt.get("payment_id") != state["payment"]["payment_id"]:
        raise ValueError("payment event does not belong to this run")
    payment = {**state["payment"], "status": evt["status"], "receipt": evt.get("receipt"), "reason": evt.get("reason")}
    return Command(update={"payment": payment}, goto=_after_status(evt["status"]))


async def notify_unresolved(state: RunState, runtime: Runtime[Deps]) -> Command:
    """Tell the user the outcome is not known, once, and keep waiting for the bank's answer (ADR D35)."""
    d = runtime.context
    text = outcome_unknown(_amount(state), state["payee"]["display_name"])
    deleg = await dlg.ensure_notice(state, d, "unresolved")
    token = await d.tokens.user_token(state["subject"], "gateway", "notify:send")
    await send_notification(d, token, f"{state['run_id']}:unresolved", text, ["whatsapp", "email"],
                            f"Payment not confirmed yet: {state['payee']['display_name']}", dlg.run_header({**state, **deleg}))
    return Command(update=deleg, goto="await_settlement")


async def notify_result(state: RunState, runtime: Runtime[Deps]) -> dict:
    d = runtime.context
    p, payee = state["payment"], state["payee"]
    amount = _amount(state)
    if p["status"] == "settled":
        text = f"Paid {amount} to {payee['display_name']} ({payee['masked_account']}). Reference: {state['intent']['reference']}."
        subject, outcome = f"Payment settled: {amount} to {payee['display_name']}", "settled"
    else:
        # The bank agent signs failed or rejected only when the bank has no such payment (ADR D35).
        text = f"The payment of {amount} to {payee['display_name']} did not go through ({p.get('reason') or p['status']}). No money left your account."
        subject, outcome = f"Payment not completed: {payee['display_name']}", p["status"]
    deleg = await dlg.ensure_notice(state, d, "result")
    token = await d.tokens.user_token(state["subject"], "gateway", "notify:send")
    await send_notification(d, token, f"{state['run_id']}:result", text, ["whatsapp", "email"], subject, dlg.run_header({**state, **deleg}))
    await dlg.revoke_run(state, d, outcome)
    return {"outcome": outcome, "reply": text, **deleg}


async def reply(state: RunState, runtime: Runtime[Deps]) -> dict:
    d = runtime.context
    try:
        token = await d.tokens.user_token(state["subject"], "gateway", "notify:send")
    except NotLinked:
        return {}
    await send_notification(d, token, f"{state['run_id']}:reply", state["reply"], ["whatsapp"], header=dlg.run_header(state))
    await dlg.revoke_run(state, d, state.get("outcome") or "reply")
    return {}
