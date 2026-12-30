"""The extraction claim (ADR D36): which model and prompt read the bill. It is evidence, never authority."""

from __future__ import annotations

import http.server
import json
import threading
from pathlib import Path

import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.runtime import Runtime

import mandate_orchestrator
from mandate_orchestrator import llm
from mandate_orchestrator.graph.nodes import submit_payment
from mandate_orchestrator.llm import BillExtraction, LangChainBrain, unavailable

from .fakes import FakeBrain, approval_decided, bescom_mail, inbound
from .test_delegation import RUN, Clock, FakeTrust, World

ARCHIVED = Path(mandate_orchestrator.__file__).parent / "prompt_descriptor.json"
FIELDS = {"is_bill": True, "biller_name": "BESCOM", "amount_text": "Rs. 2,450.00", "currency": "INR"}


def supplied(**over) -> dict:
    return {"source": "orchestrator_claim", "availability": "supplied", "configured_model": "model-a", "reported_model": "model-a-1",
            "provider_request_id": "msg_1", "prompt_hash": llm.prompt_hash(), **over}


class ClaimingBrain(FakeBrain):
    def __init__(self, claim: dict | None) -> None:
        super().__init__()
        self.claim = claim

    async def extract_bill(self, sender: str, subject: str, body: str) -> BillExtraction:
        ex = await super().extract_bill(sender, subject, body)
        ex._claim = self.claim
        return ex


def world(claim: dict | None, **kw) -> World:
    w = World(**kw)
    w.brain = w.deps.brain = ClaimingBrain(claim)  # type: ignore[assignment]
    w.gateway.mail = [bescom_mail("2,450.00")]
    return w


async def approve(w: World, approvals: dict) -> None:
    w.gateway.approvals = approvals
    await w.d.handle(approval_decided(approvals[f"{RUN}:approval"], RUN, "approved", (await w.state())["intent_hash"]))


@pytest.mark.parametrize("claim", [None, unavailable("not_supplied"), supplied(), supplied(configured_model="other", reported_model=None),
                                   supplied(provider_request_id="payments:any", prompt_hash="A" * 43)])
async def test_extraction_provenance_cannot_change_authority(claim):
    async def authority(c: dict | None) -> tuple:
        w = world(c)
        await w.d.handle(inbound("please pay my BESCOM bill"))
        await approve(w, w.gateway.approvals)
        s = await w.state()
        issued = [{k: v for k, v in x.items() if k != "certificate"} for x in w.trust.runs + w.trust.payments]
        return issued, w.trust.calls, w.tokens.issued, s["intent"], s["intent_hash"], s["evaluation"], s["payee"], w.bank.submit_calls

    assert await authority(claim) == await authority(supplied(configured_model="baseline"))


async def test_extraction_claim_survives_restart():
    saver, clock = InMemorySaver(), Clock()
    trust = FakeTrust(clock)
    w1 = world(supplied(), saver=saver, trust=trust, clock=clock)
    await w1.d.handle(inbound("please pay my BESCOM bill"))
    # A new process with another model and prompt resumes the run.
    w2 = world(supplied(configured_model="model-b", prompt_hash="B" * 43), saver=saver, trust=trust, clock=clock)
    await approve(w2, w1.gateway.approvals)
    assert w2.bank.claims == [supplied()]


async def test_missing_metadata_is_named_not_invented():
    w = world(None)
    await w.d.handle(inbound("please pay my BESCOM bill"))
    await approve(w, w.gateway.approvals)
    assert w.bank.claims == [unavailable("not_supplied")]


async def test_a_run_checkpointed_before_the_claim_existed_says_so():
    w = world(supplied())
    await w.d.handle(inbound("please pay my BESCOM bill"))
    s = await w.state()
    old = {**s, "bill": {k: v for k, v in s["bill"].items() if k != "extraction_claim"},
           "approval": {**s["approval"], "assertion": f"assertion-for:{s['intent_hash']}"}}
    await submit_payment(old, Runtime(context=w.deps))  # type: ignore[arg-type]
    assert w.bank.claims == [unavailable("legacy_checkpoint")]


def answer(**over) -> dict:
    return {"id": "msg_42", "type": "message", "role": "assistant", "model": "model-a-20260101", "stop_reason": "tool_use", "stop_sequence": None,
            "content": [{"type": "tool_use", "id": "toolu_1", "name": "BillExtraction", "input": FIELDS}],
            "usage": {"input_tokens": 1, "output_tokens": 1}, **over}


async def extract(body: dict) -> BillExtraction:
    """The real client against a local stand-in for the provider's API."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers["Content-Length"]))
            data = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args: object) -> None:
            pass

    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as srv:
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        try:
            brain = LangChainBrain("model-a", "test-key", timeout=5, base_url=f"http://127.0.0.1:{srv.server_port}")
            return await brain.extract_bill("a <a@b.example>", "s", "Rs. 2,450.00")
        finally:
            srv.shutdown()


async def test_the_claim_comes_from_the_provider_response():
    ex = await extract(answer())
    assert ex.amount_text == "Rs. 2,450.00"
    assert ex.claim == supplied(reported_model="model-a-20260101", provider_request_id="msg_42")


async def test_model_output_cannot_set_the_claim():
    forged = {**FIELDS, "_claim": {"configured_model": "forged"}, "claim": {"configured_model": "forged"}, "configured_model": "forged"}
    ex = await extract(answer(content=[{"type": "tool_use", "id": "toolu_1", "name": "BillExtraction", "input": forged}]))
    assert ex.claim is not None and ex.claim["configured_model"] == "model-a"
    assert "claim" not in json.dumps(BillExtraction.model_json_schema())


async def test_implausible_provider_values_become_null():
    ex = await extract(answer(id="x" * 201, model="line\nbreak"))
    assert ex.claim is not None and (ex.claim["provider_request_id"], ex.claim["reported_model"]) == (None, None)


async def test_an_unusable_answer_is_an_error_not_an_empty_bill():
    with pytest.raises(Exception, match="is_bill"):
        await extract(answer(content=[{"type": "tool_use", "id": "toolu_1", "name": "BillExtraction", "input": {}}]))
    with pytest.raises(ValueError, match="no structured extraction"):
        await extract(answer(content=[{"type": "text", "text": "I refuse"}], stop_reason="end_turn"))


def test_the_archived_prompt_descriptor_is_current():
    assert json.loads(ARCHIVED.read_text(encoding="ascii")) == llm.prompt_descriptor(), \
        "a prompt, schema or limit changed: run python -m tests.write_prompt_descriptor and commit the file"


def test_the_prompt_hash_covers_every_part(monkeypatch):
    base = llm.prompt_hash()
    seen = {base}
    for name, value in (("UNDERSTAND_SYSTEM", "x"), ("EXTRACT_SYSTEM", "x"), ("EMAIL_TEMPLATE", "x"), ("LIMITS", {**llm.LIMITS, "body": 1})):
        with monkeypatch.context() as m:
            m.setattr(llm, name, value)
            seen.add(llm.prompt_hash())
    assert len(seen) == 5 and llm.prompt_hash() == base
