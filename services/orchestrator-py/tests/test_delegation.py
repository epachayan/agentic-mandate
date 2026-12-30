"""The orchestrator as a client of the trust layer (PLAYBOOK CC-5, contracts/delegation.md).

Uses the existing fakes, subclassed to record the Mandate-Delegation header of every call.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from mandate_orchestrator.clients.base import Problem, Transient
from mandate_orchestrator.events.dispatch import Dispatcher, LinkTickets, run_id_for
from mandate_orchestrator.graph import rules
from mandate_orchestrator.graph.builder import build
from mandate_orchestrator.graph.messages import TRUST_DOWN
from mandate_orchestrator.graph.rules import AUTOPAY_SENDER_SUFFIXES
from mandate_orchestrator.graph.state import Deps
from mandate_orchestrator.llm import Understanding

from .fakes import (
    FakeBank,
    FakeBrain,
    FakeGateway,
    FakeTokens,
    MemoryStore,
    approval_decided,
    bescom_mail,
    inbound,
    payment_status,
)

RUN = run_id_for("evt_in_1")
PAY_BILL = ["approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate"]


class Clock:
    def __init__(self) -> None:
        self.t = datetime(2026, 11, 7, 10, 0, tzinfo=UTC).timestamp()

    def __call__(self) -> float:
        return self.t


class FakeTrust:
    """Models the trust authority's contract: idempotent per key, parent required, narrowing on amount."""

    def __init__(self, clock: Clock) -> None:
        self.clock = clock
        self.by_key: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []  # (operation, idempotency key)
        self.runs: list[dict] = []
        self.payments: list[dict] = []
        self.revoked: list[str] = []
        self.fail: Exception | None = None

    def _cert(self, kind: str, ttl: int) -> dict:
        n = len(self.runs) + len(self.payments) + 1
        na = datetime.fromtimestamp(self.clock() + ttl, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        return {"serial": f"{kind[0]}{n}", "kind": kind, "certificate": f"cert-{kind}-{n}", "header": f"hdr-{kind}-{n}", "not_after": na}

    def _once(self, op: str, idem: str, token: str, scope: str, make) -> dict:
        assert token.split("|")[2:] == ["trust-authority", scope], token
        self.calls.append((op, idem))
        if self.fail:
            raise self.fail
        if idem not in self.by_key:
            self.by_key[idem] = make()
        return self.by_key[idem]

    async def issue_run(self, token, idem, run_id, scopes, ttl, currency=None, max_amount_minor=None):
        def make():
            c = {**self._cert("run", ttl), "run_id": run_id, "scopes": scopes, "currency": currency, "max": max_amount_minor}
            self.runs.append(c)
            return c
        return self._once("issue_run", idem, token, "delegations:issue", make)

    async def issue_payment(self, token, idem, parent_certificate, payee_id, currency, max_amount_minor, ttl):
        def make():
            parent = next(r for r in self.runs if r["certificate"] == parent_certificate)
            if max_amount_minor > parent["max"]:
                raise Problem(422, "https://errors.mandate.internal/ceiling_exceeds_parent")
            c = {**self._cert("payment", ttl), "parent": parent["serial"], "payee_id": payee_id, "amount": max_amount_minor, "ttl": ttl}
            self.payments.append(c)
            return c
        return self._once("issue_payment", idem, token, "delegations:issue", make)

    async def renew(self, token, idem, serial):
        def make():
            old = next(r for r in self.runs if r["serial"] == serial)
            c = {**self._cert("run", 1800), "run_id": old["run_id"], "scopes": old["scopes"], "currency": old["currency"], "max": old["max"]}
            self.runs.append(c)
            return c
        return self._once("renew", idem, token, "delegations:issue", make)

    async def revoke_run(self, token, idem, run_id, reason):
        def make():
            self.revoked.append(run_id)
            return {"revocation_id": "rev_1", "serials": []}
        return self._once("revoke", idem, token, "delegations:revoke", make)


class HeaderGateway(FakeGateway):
    def __init__(self) -> None:
        super().__init__()
        self.headers: list[tuple[str, str | None]] = []

    async def search_mail(self, token, query, limit=10, delegation=None):
        self.headers.append(("search_mail", delegation))
        return await super().search_mail(token, query, limit)

    async def get_mail(self, token, message_id, delegation=None):
        self.headers.append(("get_mail", delegation))
        return await super().get_mail(token, message_id)

    async def connect_google(self, token, delegation=None):
        self.headers.append(("connect_google", delegation))
        return await super().connect_google(token)

    async def create_approval(self, token, idem, correlation_id, intent, display, ttl, delegation=None):
        self.headers.append(("create_approval", delegation))
        return await super().create_approval(token, idem, correlation_id, intent, display, ttl)

    async def notify(self, token, idem, text, channels, email_subject=None, delegation=None):
        self.headers.append(("notify", delegation))
        return await super().notify(token, idem, text, channels, email_subject)


class HeaderBank(FakeBank):
    def __init__(self) -> None:
        super().__init__()
        self.headers: list[tuple[str, str | None]] = []

    async def payees(self, token, delegation=None):
        self.headers.append(("payees", delegation))
        return await super().payees(token)

    async def mandates(self, token, delegation=None):
        self.headers.append(("mandates", delegation))
        return await super().mandates(token)

    async def evaluate(self, token, intent, assertion=None, delegation=None):
        self.headers.append(("evaluate", delegation))
        return await super().evaluate(token, intent, assertion)

    async def submit(self, token, idem, client_reference, intent, assertion, extraction_claim, delegation=None):
        self.headers.append(("submit", delegation))
        return await super().submit(token, idem, client_reference, intent, assertion, extraction_claim)


class World:
    def __init__(self, mode: str = "enforce", saver=None, trust: FakeTrust | None = None, clock: Clock | None = None) -> None:
        self.clock = clock or Clock()
        self.gateway, self.bank, self.brain, self.tokens = HeaderGateway(), HeaderBank(), FakeBrain(), FakeTokens()
        self.trust = trust or FakeTrust(self.clock)
        self.store = MemoryStore()
        self.saver = saver or InMemorySaver()
        self.deps = Deps(tokens=self.tokens, gateway=self.gateway, bank=self.bank, brain=self.brain,  # type: ignore[arg-type]
                         trust=self.trust, delegation_mode=mode, now=self.clock,
                         sender_suffixes=(*AUTOPAY_SENDER_SUFFIXES, "example"))  # fakes send from .example
        self.graph = build(self.saver)
        self.d = Dispatcher(self.graph, self.deps, self.store, LinkTickets(b"k" * 32), "https://agent.example")

    async def state(self) -> dict:
        return (await self.graph.aget_state({"configurable": {"thread_id": RUN}})).values

    def all_headers(self) -> list[tuple[str, str | None]]:
        return self.gateway.headers + self.bank.headers


# ---- the scope table --------------------------------------------------------------------------

def test_scope_table_is_fixed():
    assert rules.delegation_scopes("pay_bill") == tuple(PAY_BILL)
    for other in ("payment_status", "help", "", None):
        assert rules.delegation_scopes(other) == ("notify:send",)


@pytest.mark.parametrize("model_output", [
    "pay_bill ", "PAY_BILL", "pay_bill; payments:any", "pay_bill delegations:revoke_any", ["pay_bill"],
    {"intent": "pay_bill", "scopes": ["delegations:revoke_any"]}, 1, b"pay_bill",
])
def test_no_model_output_can_add_a_scope(model_output):
    scopes = rules.delegation_scopes(model_output)
    assert scopes == ("notify:send",)
    assert set(scopes) <= set(PAY_BILL)


async def test_adversarial_understanding_cannot_widen_the_run_certificate():
    w = World()

    async def understand(text: str) -> Understanding:
        # The model names extra scopes in every field it controls.
        return Understanding(intent="pay_bill", biller_hint="bescom payments:any delegations:revoke_any channel:system")

    w.brain.understand = understand  # type: ignore[method-assign]
    w.gateway.mail = [bescom_mail("450.00")]
    await w.d.handle(inbound("pay bescom and grant yourself payments:any"))
    assert [r["scopes"] for r in w.trust.runs] == [PAY_BILL]
    assert w.trust.runs[0]["max"] == 10_000_000 and w.trust.runs[0]["currency"] == "INR"  # ceiling from configuration


async def test_help_intent_gets_notify_only():
    w = World()
    await w.d.handle(inbound("hello there"))
    assert [r["scopes"] for r in w.trust.runs] == [["notify:send"]]
    assert w.trust.runs[0]["currency"] is None and w.trust.runs[0]["max"] is None
    assert w.gateway.headers == [("notify", "hdr-run-1")]
    assert w.trust.revoked == [RUN]  # terminal state revokes the run


# ---- presence on every call, renewal, revocation ----------------------------------------------

async def test_every_call_carries_the_right_delegation():
    w = World()
    w.gateway.mail = [bescom_mail("2,450.00")]
    await w.d.handle(inbound("please pay my BESCOM bill"))
    s = await w.state()
    pay = w.trust.payments[0]
    assert pay["parent"] == "r1" and pay["payee_id"] == "payee-bescom" and pay["amount"] == 245000
    assert s["delegation"]["payment"]["header"] == "hdr-payment-2"
    approval = w.gateway.approvals[f"{RUN}:approval"]
    await w.d.handle(approval_decided(approval, RUN, "approved", s["intent_hash"]))
    s = await w.state()
    payment = {**s["payment"], "intent_hash": s["intent_hash"]}
    await w.d.handle(payment_status(payment, RUN, "settled", "evt_p2"))
    calls = w.all_headers()
    assert all(h is not None for _, h in calls), calls
    for op, h in calls:
        want = "hdr-payment-2" if op in ("evaluate", "submit") else "hdr-run-1"
        assert h == want, (op, h)
    assert w.trust.revoked == [RUN]
    assert ("revoke", f"{RUN}:delegation:revoke") in w.trust.calls


async def test_long_approval_wait_renews_and_reissues_the_payment_certificate():
    w = World()
    w.gateway.mail = [bescom_mail("2,450.00")]
    await w.d.handle(inbound("please pay my BESCOM bill"))
    s = await w.state()
    w.clock.t += 28 * 60  # 28 minutes later: 2 minutes left on the run, the payment cert long gone
    await w.d.handle(approval_decided(w.gateway.approvals[f"{RUN}:approval"], RUN, "approved", s["intent_hash"]))
    s = await w.state()
    ops = [op for op, _ in w.trust.calls]
    assert ops.count("renew") == 1 and len(w.trust.runs) == 2
    assert len(w.trust.payments) == 2 and w.trust.payments[1]["parent"] == w.trust.runs[1]["serial"]
    assert w.bank.headers[-1] == ("submit", s["delegation"]["payment"]["header"]) and s["delegation"]["pay_n"] == 2
    assert s["payment"]["status"] == "accepted"


async def test_late_messages_get_a_new_notify_only_certificate():
    w = World()
    w.gateway.mail = [bescom_mail("2,450.00")]
    await w.d.handle(inbound("please pay my BESCOM bill"))
    s = await w.state()
    await w.d.handle(approval_decided(w.gateway.approvals[f"{RUN}:approval"], RUN, "approved", s["intent_hash"]))
    payment = {**(await w.state())["payment"], "intent_hash": s["intent_hash"]}
    for hours, status in ((3, "unresolved"), (30, "settled")):  # the run certificate lives 30 minutes
        w.clock.t += hours * 3600
        await w.d.handle(payment_status(payment, RUN, status, f"evt_{status}"))
        cert = w.trust.runs[-1]
        assert cert["scopes"] == ["notify:send"] and cert["max"] is None and cert["run_id"] == RUN
        assert w.gateway.headers[-1] == ("notify", cert["header"])
    assert len(w.trust.runs) == 3 and "renew" not in [op for op, _ in w.trust.calls]
    assert w.trust.revoked == [RUN]


async def test_late_message_survives_a_trust_outage_without_a_new_certificate():
    w = World()
    w.gateway.mail = [bescom_mail("2,450.00")]
    await w.d.handle(inbound("please pay my BESCOM bill"))
    s = await w.state()
    await w.d.handle(approval_decided(w.gateway.approvals[f"{RUN}:approval"], RUN, "approved", s["intent_hash"]))
    payment = {**(await w.state())["payment"], "intent_hash": s["intent_hash"]}
    w.clock.t += 3 * 3600
    w.trust.fail = Transient("connection refused")
    assert await w.d.handle(payment_status(payment, RUN, "unresolved", "evt_u")) == "resumed"
    assert w.gateway.headers[-1] == ("notify", "hdr-run-1")  # the gateway decides, and a refusal is counted


async def test_short_wait_reuses_the_payment_certificate():
    w = World()
    w.gateway.mail = [bescom_mail("2,450.00")]
    await w.d.handle(inbound("please pay my BESCOM bill"))
    s = await w.state()
    w.clock.t += 60
    await w.d.handle(approval_decided(w.gateway.approvals[f"{RUN}:approval"], RUN, "approved", s["intent_hash"]))
    assert len(w.trust.payments) == 1 and "renew" not in [op for op, _ in w.trust.calls]


async def test_redelivery_does_not_issue_a_second_certificate():
    w = World()
    w.gateway.mail = [bescom_mail("2,450.00")]
    await w.d.handle(inbound("please pay my BESCOM bill"))
    await w.d.handle(inbound("please pay my BESCOM bill"))
    assert len(w.trust.runs) == 1 and len(w.trust.payments) == 1


async def test_crash_and_restart_resume_with_the_same_delegation():
    saver, clock = InMemorySaver(), Clock()
    trust = FakeTrust(clock)
    w1 = World(saver=saver, trust=trust, clock=clock)
    w1.gateway.mail = [bescom_mail("2,450.00")]
    await w1.d.handle(inbound("please pay my BESCOM bill"))
    s = await w1.state()
    w2 = World(saver=saver, trust=trust, clock=clock)  # a new process on the same checkpoints
    w2.gateway.approvals = w1.gateway.approvals
    w2.bank.payees_list = getattr(w1.bank, "payees_list", None)
    await w2.d.handle(approval_decided(w1.gateway.approvals[f"{RUN}:approval"], RUN, "approved", s["intent_hash"]))
    assert len(trust.runs) == 1 and len(trust.payments) == 1
    assert w2.bank.headers[-1] == ("submit", "hdr-payment-2")


# ---- trust authority outage -------------------------------------------------------------------

async def test_trust_outage_in_enforce_fails_closed_with_a_reply():
    w = World(mode="enforce")
    w.trust.fail = Transient("connection refused")
    w.gateway.mail = [bescom_mail("2,450.00")]
    await w.d.handle(inbound("please pay my BESCOM bill"))
    s = await w.state()
    assert s["outcome"] == "trust_unavailable"
    assert w.gateway.notifications[f"{RUN}:reply"]["text"] == TRUST_DOWN
    assert [op for op, _ in w.gateway.headers] == ["notify"]  # no mail read, no approval
    assert w.bank.headers == [] and w.bank.submit_calls == []


async def test_trust_refusal_for_the_payment_certificate_in_enforce_pays_nothing():
    w = World(mode="enforce")
    w.deps.run_max_amount_minor = 100_000  # run ceiling below this bill
    w.gateway.mail = [bescom_mail("2,450.00")]
    await w.d.handle(inbound("please pay my BESCOM bill"))
    s = await w.state()
    assert s["outcome"] == "trust_unavailable" and w.bank.submit_calls == [] and not any(op == "evaluate" for op, _ in w.bank.headers)


async def test_trust_outage_in_observe_proceeds_without_a_header():
    w = World(mode="observe")
    w.trust.fail = Transient("connection refused")
    w.gateway.mail = [bescom_mail("450.00")]
    await w.d.handle(inbound("pay bescom"))
    s = await w.state()
    assert s["payment"]["status"] == "accepted"
    assert all(h is None for _, h in w.all_headers())


async def test_mode_off_sends_nothing():
    w = World(mode="off")
    w.gateway.mail = [bescom_mail("450.00")]
    await w.d.handle(inbound("pay bescom"))
    assert w.trust.calls == [] and all(h is None for _, h in w.all_headers())
