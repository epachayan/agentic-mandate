"""Test doubles that model the real services' contracts (idempotency, problem types, hashes)."""

from __future__ import annotations

import contextlib
import json
import re
from collections import defaultdict

from mandate_orchestrator import canon
from mandate_orchestrator.clients.base import Problem, Transient
from mandate_orchestrator.events.dispatch import TYPE_APPROVAL, TYPE_MESSAGE, TYPE_PAYMENT
from mandate_orchestrator.llm import BillExtraction, Understanding
from mandate_orchestrator.security.tokens import NotLinked

SUB = "3f6c1a2e-9b7d-4f1e-8a55-0c2d9e4b7a10"
WA = "919800000001"


class FakeTokens:
    def __init__(self, linked: set[str] | None = None) -> None:
        self.linked = linked if linked is not None else {SUB}
        self.issued: list[tuple[str, str, str]] = []

    async def user_token(self, subject: str, audience: str, scope: str) -> str:
        if subject not in self.linked:
            raise NotLinked(subject)
        self.issued.append((subject, audience, scope))
        return f"tok|{subject}|{audience}|{scope}"

    async def service_token(self, scope: str) -> str:
        return f"svc|{scope}"


def _scope(token: str, audience: str, scope: str) -> None:
    _, _, aud, sc = token.split("|")
    if aud != audience or sc != scope:
        raise Problem(403, "https://errors.mandate.internal/insufficient_scope", f"{aud}/{sc} used for {audience}/{scope}")


class FakeGateway:
    def __init__(self) -> None:
        self.mail: list[dict] = []
        self.connected = True
        self.approvals: dict[str, dict] = {}
        self.notifications: dict[str, dict] = {}
        self.invites: list[tuple[str, str]] = []

    async def search_mail(self, token: str, query: str, limit: int = 10) -> list[dict]:
        _scope(token, "gateway", "mail:read")
        if not self.connected:
            raise Problem(409, "https://errors.mandate.internal/mail_not_connected")
        return [{"id": m["id"]} for m in self.mail][:limit]

    async def get_mail(self, token: str, message_id: str) -> dict:
        _scope(token, "gateway", "mail:read")
        return next(m for m in self.mail if m["id"] == message_id)

    async def connect_google(self, token: str) -> str:
        return "https://accounts.google.example/auth?x"

    async def create_approval(self, token: str, idem: str, correlation_id: str, intent: dict, display: dict, ttl: int) -> dict:
        _scope(token, "gateway", "approvals:request")
        i = canon.Intent.parse(intent)
        if idem in self.approvals:
            return self.approvals[idem]
        a = {"approval_id": f"apv_{len(self.approvals):022d}", "intent_hash": i.hash(), "status": "pending",
             "expires_at": "2026-11-07T10:15:00Z", "correlation_id": correlation_id, "display": display}
        self.approvals[idem] = a
        return a

    async def notify(self, token: str, idem: str, text: str, channels: list[str], email_subject: str | None = None) -> dict:
        _scope(token, "gateway", "notify:send")
        self.notifications.setdefault(idem, {"text": text, "channels": channels, "subject": email_subject})
        return {"results": {c: "sent" for c in channels}}

    async def link_invite(self, service_token: str, wa_id: str, url: str) -> None:
        assert service_token == "svc|channel:system"
        self.invites.append((wa_id, url))


class FakeBank:
    def __init__(self, auto_limit_minor: int = 200000) -> None:
        self.payee_list = [{"payee_id": "payee-bescom", "display_name": "BESCOM", "masked_account": "XXXXXXXX1234",
                            "aliases": ["bescom", "bangalore electricity"], "category": "utility"},
                           {"payee_id": "payee-airtel", "display_name": "Airtel Broadband", "masked_account": "XXXX9876",
                            "aliases": ["airtel"], "category": "telecom"}]
        self.mandate_list = [{"mandate_id": "vrp-1", "status": "authorised", "currency": "INR"}]
        self.auto_limit = auto_limit_minor
        self.payments: dict[str, dict] = {}
        self.submit_calls: list[str] = []
        self.claims: list[dict] = []
        self.submit_failures = 0
        self.used_jtis: set[str] = set()

    async def payees(self, token: str) -> list[dict]:
        _scope(token, "bank-agent", "payees:read")
        return self.payee_list

    async def mandates(self, token: str) -> list[dict]:
        _scope(token, "bank-agent", "payees:read")
        return self.mandate_list

    def _decide(self, i: canon.Intent, assertion: str | None) -> dict:
        if i.payee_id not in {p["payee_id"] for p in self.payee_list}:
            return {"allow": False, "require_approval": False, "reasons": ["payee_not_registered"]}
        needs = i.amount_minor > self.auto_limit
        ok = (not needs) or (assertion == f"assertion-for:{i.hash()}")
        return {"allow": ok, "require_approval": needs, "reasons": ["above_auto_approve_limit"] if needs else []}

    async def evaluate(self, token: str, intent: dict, assertion: str | None = None) -> dict:
        _scope(token, "bank-agent", "payments:initiate")
        i = canon.Intent.parse(intent)
        return {**self._decide(i, assertion), "intent_hash": i.hash()}

    async def submit(self, token: str, idem: str, client_reference: str, intent: dict, assertion: str | None, extraction_claim: dict):
        _scope(token, "bank-agent", "payments:initiate")
        self.submit_calls.append(idem)
        self.claims.append(extraction_claim)
        if self.submit_failures:
            self.submit_failures -= 1
            raise Transient("bank agent unavailable")
        i = canon.Intent.parse(intent)
        if idem in self.payments:
            return 200, self.payments[idem]
        d = self._decide(i, assertion)
        if not d["allow"]:
            kind = "approval_required" if d["require_approval"] else "policy_denied"
            raise Problem(403, f"https://errors.mandate.internal/{kind}", "", {"reasons": d["reasons"]})
        p = {"payment_id": f"pay_{len(self.payments):022d}", "status": "accepted", "intent_hash": i.hash(),
             "client_reference": client_reference}
        self.payments[idem] = p
        return 202, p


class FakeBrain:
    """Deterministic stand-in for the model; it 'extracts' whatever amount_text the test planted."""

    def __init__(self) -> None:
        self.overrides: dict[str, BillExtraction] = {}

    async def understand(self, text: str) -> Understanding:
        if re.search(r"\bpay\b", text, re.I):
            m = re.search(r"pay (?:my )?(\w+)", text, re.I)
            return Understanding(intent="pay_bill", biller_hint=m.group(1) if m and m.group(1).lower() != "bill" else None)
        if "status" in text.lower():
            return Understanding(intent="payment_status")
        return Understanding(intent="help")

    async def extract_bill(self, sender: str, subject: str, body: str) -> BillExtraction:
        for key, ex in self.overrides.items():
            if key in body:
                return ex
        m = re.search(r"(Rs\.?|₹)\s?([\d,]+\.\d{2})", body)
        biller = re.search(r"^(.*?) <", sender)
        return BillExtraction(is_bill=bool(m), biller_name=biller.group(1) if biller else None,
                              amount_text=m.group(0) if m else None, currency="INR", billing_period="Oct 2026")


def bescom_mail(amount: str = "1,450.00", mid: str = "m1") -> dict:
    return {"id": mid, "from": "BESCOM Billing <bills@bescom.example>", "subject": "Your October electricity bill",
            "received_at": "2026-11-05T09:00:00Z", "text": f"Dear customer, your bill for Oct 2026 is Rs. {amount}. Due 20 Nov."}


class MemoryStore:
    def __init__(self, links: dict[str, str] | None = None) -> None:
        self.links = links if links is not None else {WA: SUB}
        self.done: set[str] = set()
        self._locks: dict[str, object] = defaultdict(lambda: __import__("asyncio").Lock())

    async def seen(self, event_id: str) -> bool:
        return event_id in self.done

    async def mark_seen(self, event_id: str, event_type: str) -> None:
        self.done.add(event_id)

    @contextlib.asynccontextmanager
    async def run_lock(self, run_id: str):
        async with self._locks[run_id]:  # type: ignore[attr-defined]
            yield

    async def link_by_wa_id(self, wa_id: str):
        from mandate_orchestrator.db import Link
        sub = self.links.get(wa_id)
        return Link(wa_id, sub, "sealed", "k1") if sub else None


def event(etype: str, data: dict, eid: str, correlation: str | None = None) -> bytes:
    return json.dumps({"specversion": "1.0", "id": eid, "source": "//test", "type": etype, "time": "2026-11-07T10:00:00Z",
                       "datacontenttype": "application/json",
                       "traceparent": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
                       "correlationid": correlation, "data": data}).encode()


def inbound(text: str, eid: str = "evt_in_1", wa: str = WA) -> bytes:
    return event(TYPE_MESSAGE, {"channel": "whatsapp", "message_id": "wamid." + eid, "wa_id": wa, "kind": "text", "text": text,
                                "received_at": "2026-11-07T10:00:00Z"}, eid)


def approval_decided(approval: dict, run_id: str, decision: str, intent_hash: str, eid: str = "evt_apv_1") -> bytes:
    data = {"approval_id": approval["approval_id"], "correlation_id": run_id, "subject": SUB, "intent_hash": intent_hash,
            "decision": decision, "decided_at": "2026-11-07T10:02:00Z"}
    if decision == "approved":
        data["assertion"] = f"assertion-for:{intent_hash}"
    return event(TYPE_APPROVAL, data, eid, run_id)


def payment_status(payment: dict, run_id: str, status: str, eid: str, reason: str | None = None) -> bytes:
    data = {"payment_id": payment["payment_id"], "client_reference": run_id, "subject": SUB, "intent_hash": payment["intent_hash"],
            "status": status, "occurred_at": "2026-11-07T10:03:00Z"}
    if status in ("unresolved", "settled", "failed", "rejected"):
        data["receipt"] = "eyJ.receipt.sig"
    if reason:
        data["reason"] = reason
    return event(TYPE_PAYMENT, data, eid, run_id)
