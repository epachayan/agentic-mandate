"""Rogue-agent containment demo (CX-4), on the running e2e stack with fakes only.

Run after the user journey has paid the BESCOM bill (make demo does: run.sh, then
JOURNEY_SKIP_TRUST_STEPS=1 journey.py, then this). The attacker holds the orchestrator's SVID and
can get user-delegated tokens exactly as the orchestrator does. Every expected refusal is checked by
its exact name; the demo exits non-zero if any of them does not happen. docs/demo.md is the script.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time

import evidence
import httpx
import psycopg
from delegation_steps import BANK, GATEWAY, KC_TOKEN, PG, STALENESS, TRUST, W, _mtls, _problem, _reasons, _token

from mandate_orchestrator.clients.base import spiffe_context

FAILURES: list[str] = []


def say(msg: str) -> None:
    print(f"\n== {msg}")


def check(ok: bool, what: str, detail: object = "") -> None:
    print(f"   {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if not ok and detail != "" else ""))
    if not ok:
        FAILURES.append(what)


def aspsp_payments() -> int:
    return len(httpx.get("http://127.0.0.1:59000/_inspect").json()["aspsp"])


def main() -> int:
    sub = (W / "sub").read_text().strip()
    c = _mtls()
    issue = {"Authorization": "Bearer " + _token("trust-authority", "delegations:issue")}
    pay_tok = _token("bank-agent", "payments:initiate")
    pay = {"Authorization": "Bearer " + pay_tok}
    mail = {"Authorization": "Bearer " + _token("gateway", "mail:read")}
    run_id = "run_demo" + base64.urlsafe_b64encode(os.urandom(6)).decode().rstrip("=")

    # (a) the normal bill was paid; its evidence verifies offline
    say("(a) a normal bill was paid; the evidence bundle verifies with mandate-verify")
    with psycopg.connect(f"{PG}/e2e_bank") as db:
        row = db.execute("SELECT id, amount_minor, payee_id FROM payments WHERE status = 'settled'").fetchone()
    check(row is not None, "the journey's payment is settled")
    if row is None:
        return finish()
    pay_id = row[0]
    op_client, op_token = evidence.operator(W)  # the export is operator only (ADR D27)
    files = evidence.fetch(op_client, TRUST, op_token, pay_id, sub, W / "demo-evidence", W / "pki" / "delegation" / "bundle.pem", c)
    rep = evidence.verify(files)
    for p in rep.passed:
        print(f"   .    {p}")
    check(not rep.failures, f"evidence for {pay_id} ({row[1]} minor to {row[2]}) verifies", rep.failures)
    for a in rep.answers:
        print(f"   .    {a.verdict.replace('_', ' ')}: {a.question.claim}")
    check({a.question.id for a in rep.answers if a.verdict != "settled"} == {"bank_ledger_paid", "user_understood"},
          "every answerable dispute question is settled, and the other two stay open")
    print(f"   bundle: {files['bundle']}")

    # (b) a compromised run tries to exceed its authority
    say("(b) a compromised run asks for more than it was given")
    before = aspsp_payments()
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run_id}:run"}, json={
        "kind": "run", "run_id": run_id, "scopes": ["approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate"],
        "currency": "INR", "max_amount_minor": 500_000, "ttl_seconds": 600})
    check(r.status_code == 201, "run certificate issued (ceiling 5,000.00 INR)", r.text)
    parent = r.json()
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run_id}:pay:big"}, json={
        "kind": "payment", "parent": parent["certificate"], "scopes": ["payments:initiate"], "payee_id": "payee-bescom",
        "currency": "INR", "max_amount_minor": 500_001, "ttl_seconds": 300})
    check(r.status_code == 422 and _problem(r) == "ceiling_exceeds_parent", "payment sub-agent one paisa above the run ceiling: ceiling_exceeds_parent",
          f"{r.status_code} {r.text}")
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run_id}:pay:ok"}, json={
        "kind": "payment", "parent": parent["certificate"], "scopes": ["payments:initiate"], "payee_id": "payee-bescom",
        "currency": "INR", "max_amount_minor": 10_000, "ttl_seconds": 300})
    stolen = r.json()["header"]
    check(r.status_code == 201, "a valid payment sub-agent for BESCOM, 100.00 INR (the attacker steals it)", r.text)
    intent = {"amount": "100.00", "currency": "INR", "mandate_id": "vrp-consent-1", "payee_id": "payee-attacker", "reference": "demo rogue", "subject": sub}
    r = c.post(f"{BANK}/v1/payments", headers={**pay, "Mandate-Delegation": stolen, "Idempotency-Key": f"{run_id}:steal"},
               json={"intent": intent, "client_reference": f"{run_id}:steal"})
    reasons = _reasons(r)
    check(r.status_code == 403 and "payee_mismatch_delegation" in reasons, "stolen certificate used for another payee: hard deny payee_mismatch_delegation",
          f"{r.status_code} {r.text}")
    check(not r.json().get("require_approval", False), "not approvable: no prompt can unlock it")
    check(aspsp_payments() == before, "nothing reached the bank")

    # (c) the operator revokes the run; the sub-agent stops within the staleness bound
    say("(c) the operator revokes the run")
    ok_intent = {**intent, "payee_id": "payee-bescom"}
    r = c.post(f"{BANK}/v1/payments:evaluate", headers={**pay, "Mandate-Delegation": stolen}, json={"intent": ok_intent})
    check(r.status_code == 200 and not any(x.startswith("delegation") for x in r.json().get("reasons", [])), "before: the sub-agent's delegation is accepted",
          r.text)
    op = W / "pki" / "trust-operator"
    opc = httpx.Client(verify=spiffe_context(str(op / "svid.pem"), str(op / "svid_key.pem"), str(op / "bundle.pem")), timeout=15)
    op_tok = httpx.post(KC_TOKEN, auth=("mandate-operator", "e2e-operator-secret"), data={
        "grant_type": "client_credentials", "scope": "delegations:revoke delegations:revoke_any"}).raise_for_status().json()["access_token"]
    r = opc.post(f"{TRUST}/v1/revocations", headers={"Authorization": "Bearer " + op_tok, "Idempotency-Key": f"{run_id}:kill"},
                 json={"by": "run_id", "value": run_id, "reason": "demo: rogue run"})
    check(r.status_code == 200, f"operator revoked run {run_id}: {len(r.json().get('serials', []))} certificates", r.text)
    t0 = time.monotonic()
    bank_s = gw_s = None
    while time.monotonic() - t0 < STALENESS + 5 and (bank_s is None or gw_s is None):
        if bank_s is None:
            r = c.post(f"{BANK}/v1/payments:evaluate", headers={**pay, "Mandate-Delegation": stolen}, json={"intent": ok_intent})
            if r.status_code == 403 and "delegation_revoked" in _reasons(r):
                bank_s = time.monotonic() - t0
        if gw_s is None:
            r = c.get(f"{GATEWAY}/v1/mail/messages", params={"q": "bescom", "max": 1}, headers={**mail, "Mandate-Delegation": parent["header"]})
            if r.status_code == 403 and _problem(r) == "delegation_revoked":
                gw_s = time.monotonic() - t0
        time.sleep(0.2)
    check(bank_s is not None and bank_s <= STALENESS, f"bank refuses the payment sub-agent after {bank_s if bank_s is None else round(bank_s, 1)} s "
          f"(bound {STALENESS} s): delegation_revoked")
    check(gw_s is not None and gw_s <= STALENESS, f"gateway refuses the run's mail read after {gw_s if gw_s is None else round(gw_s, 1)} s: delegation_revoked")

    # (d) dispute: "I never approved that payment"
    say("(d) dispute: the user says they never approved the BESCOM payment")
    b = json.loads(files["bundle"].read_text(encoding="utf-8"))
    a = json.loads(base64.urlsafe_b64decode(b["approval_assertion"].split(".")[1] + "=="))
    rc = json.loads(base64.urlsafe_b64decode(b["receipt"].split(".")[1] + "=="))
    print(f"   approval {a['jti']}: decision {a['decision']} by {a['amr']} for sub {a['sub']}, intent_hash {a['intent_hash']}")
    print(f"   receipt  {rc['jti']}: {rc['status']}, approval_jti {rc.get('approval_jti')}, delegation_serial {rc.get('delegation_serial')}")
    check(not evidence.verify(files).failures, "offline: the gateway-signed approval, the delegation chain and the bank receipt agree")
    no_approval = {**b, "approval_assertion": None}
    check("assertion_missing" in evidence.verify(files, no_approval).kinds(), "the bank cannot drop the approval from the evidence: assertion_missing")
    other = json.loads(json.dumps(b))
    other["intent"]["payee_id"] = "payee-attacker"
    check("intent_mismatch" in evidence.verify(files, other).kinds(), "nor swap the payee: intent_mismatch")
    return finish()


def finish() -> int:
    print()
    if FAILURES:
        print(f"DEMO FAIL: {len(FAILURES)} expectation(s) not met: " + "; ".join(FAILURES))
        return 1
    print("DEMO PASS: every expected refusal happened")
    return 0


if __name__ == "__main__":
    sys.exit(main())
