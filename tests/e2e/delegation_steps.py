"""Agent Trust Layer steps of the e2e journey (PLAYBOOK CC-6 step 3), run after the 14 existing steps.

The attacker holds the orchestrator's SVID and can obtain user-delegated tokens exactly as the
orchestrator does. It still cannot exceed a run's ceiling, pay another payee, or keep using a
revoked or expired delegation. Every refusal is asserted by its exact name.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import pathlib
import subprocess
import sys
import time

import httpx
import psycopg

from mandate_orchestrator.clients.base import spiffe_context

W = pathlib.Path(os.environ.get("E2E_DIR", "/tmp/e2e"))
KC_TOKEN = "http://127.0.0.1:58080/realms/mandate/protocol/openid-connect/token"
TRUST = f"https://127.0.0.1:{os.environ.get('TRUST_INTERNAL_PORT', '28302')}"
BANK = "https://127.0.0.1:58202"
GATEWAY = "https://127.0.0.1:58102"
PG = "postgresql://postgres@127.0.0.1:55432"
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS = "urn:ietf:params:oauth:token-type:access_token"
STALENESS = 30


def _monitor(command: str) -> dict:
    """Runs the audit log monitor as deployed, with keys pinned before the journey tampers with anything."""
    state = W / "audit-monitor"
    state.mkdir(exist_ok=True)
    jwks = W / "audit-monitor-jwks.json"
    if not jwks.exists():
        with _mtls() as c:
            jwks.write_text(c.get(f"{TRUST}/.well-known/jwks.json").raise_for_status().text)
    out = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve().parents[2] / "tools" / "audit-monitor" / "audit_monitor.py"), command,
                          "--url", TRUST, "--state-dir", str(state), "--trust-jwks", str(jwks), "--svid-dir", str(W / "pki" / "audit-monitor"),
                          "--server-id", "spiffe://mandate.internal/ns/mandate/sa/trust-authority"], capture_output=True, text=True, timeout=60)
    assert out.stdout, out.stderr
    return json.loads(out.stdout)


def _mtls() -> httpx.Client:
    o = W / "pki" / "orchestrator"
    return httpx.Client(verify=spiffe_context(str(o / "svid.pem"), str(o / "svid_key.pem"), str(o / "bundle.pem")), timeout=15)


def _token(audience: str, scope: str) -> str:
    base = httpx.post(KC_TOKEN, data={"grant_type": "password", "client_id": "e2e-probe", "username": "nitin",
                                      "password": "Passw0rd!", "scope": "openid"}).raise_for_status().json()["access_token"]
    r = httpx.post(KC_TOKEN, auth=("mandate-agent", "e2e-secret"), data={
        "grant_type": EXCHANGE, "subject_token": base, "subject_token_type": ACCESS, "requested_token_type": ACCESS,
        "audience": audience, "scope": scope})
    r.raise_for_status()
    return r.json()["access_token"]


def _problem(r: httpx.Response) -> str:
    return (r.json().get("type") or "").rsplit("/", 1)[-1]


def _reasons(r: httpx.Response) -> list[str]:
    return r.json().get("reasons") or []


def run(step, sub: str) -> None:
    c = _mtls()
    issue = {"Authorization": "Bearer " + _token("trust-authority", "delegations:issue")}
    pay_tok = {"Authorization": "Bearer " + _token("bank-agent", "payments:initiate")}
    mail_tok = {"Authorization": "Bearer " + _token("gateway", "mail:read")}
    apv_tok = {"Authorization": "Bearer " + _token("gateway", "approvals:request")}
    revoke = {"Authorization": "Bearer " + _token("trust-authority", "delegations:revoke")}
    run_id = "run_e2eAttack" + base64.urlsafe_b64encode(os.urandom(6)).decode().rstrip("=")

    # every payment call of the journey carried a valid delegation: the authority logged a payment
    # certificate for the journey's run, and the bank (in enforce mode) accepted exactly that payment.
    with psycopg.connect(f"{PG}/e2e_trust") as db:
        rows = db.execute("SELECT run_id, detail->>'payee_id', detail->>'max_amount_minor' FROM audit_log "
                          "WHERE action = 'issue' AND outcome = 'ok' AND detail->>'kind' = 'payment'").fetchall()
    with psycopg.connect(f"{PG}/e2e_bank") as db:
        paid = db.execute("SELECT client_reference FROM payments WHERE status = 'settled'").fetchall()
    assert any(r[0] == paid[0][0] and r[1] == "payee-bescom" and r[2] == "245000" for r in rows), (rows, paid)
    step("every payment call carried a delegation: payment certificate for the run, payee-bescom, 245000 minor")

    # dispute evidence: the bank exports the journey's payment and it verifies offline; a tampered copy does not
    import evidence
    with psycopg.connect(f"{PG}/e2e_bank") as db:
        pay_id = db.execute("SELECT id FROM payments WHERE status = 'settled'").fetchone()[0]
    # ADR D27: the run's own workload is refused the export; only the operator gets it
    r = c.get(f"{BANK}/v1/payments/{pay_id}/evidence", params={"sub": sub}, headers=pay_tok)
    assert r.status_code == 403 and _problem(r) == "evidence_operator_only", r.text
    op_client, op_token = evidence.operator(W)
    r = op_client.get(f"{BANK}/v1/payments/{pay_id}/evidence", params={"sub": sub}, headers=pay_tok)
    assert r.status_code == 403 and _problem(r) == "evidence_operator_only", r.text
    step("the orchestrator cannot export evidence, not even from the operator's mTLS peer (evidence_operator_only)")
    files = evidence.fetch(op_client, TRUST, op_token, pay_id, sub, W / "evidence", W / "pki" / "delegation" / "bundle.pem", c)
    rep = evidence.verify(files)
    assert not rep.failures, rep.failures
    bundle = json.loads(files["bundle"].read_text(encoding="utf-8"))
    assert bundle["version"] == 4 and bundle["audit"]["inclusion"]["leaf_index"] == bundle["audit"]["entries"][-1]["seq"] - 1, bundle["audit"]
    assert bundle["decision_evidence"]["input_hash"] and bundle["decision_evidence"]["extraction_claim"]["source"] == "orchestrator_claim"
    answers = {a.question.id: a.verdict for a in rep.answers}  # ADR D38
    assert {q for q, v in answers.items() if v != "settled"} == {"bank_ledger_paid", "user_understood"}, answers
    assert "contradicted" not in answers.values(), answers
    forged = copy.deepcopy(bundle)
    forged["intent"]["amount"] = "24500.00"
    assert "intent_mismatch" in evidence.verify(files, forged).kinds()
    cut = copy.deepcopy(bundle)
    cut["audit"]["inclusion"]["path"] = cut["audit"]["inclusion"]["path"][:-1] or ["AAAA"]
    assert "inclusion_invalid" in evidence.verify(files, cut).kinds()
    said = json.loads(bundle["bank_response"]["body"])
    said["Data"]["Status"] = "Rejected"
    altered = {**bundle, "bank_response": {**bundle["bank_response"], "body": json.dumps(said)}}
    assert evidence.verify(files, altered).kinds() == {"bank_response_invalid"}
    step("the external bank's signed answer is in the bundle and settles bank_confirmed_paid; an altered one fails (bank_response_invalid)")
    step(f"evidence bundle v4 for {pay_id} verifies offline ({len(rep.passed)} checks, {len(bundle['audit']['entries'])} audit entries "
         "proven in the signed tree head); a forged amount fails (intent_mismatch), a cut path fails (inclusion_invalid); "
         "eight dispute questions are settled, the bank's ledger and the user's understanding stay undetermined")

    # a run agent cannot mint a payment sub-agent above its own ceiling
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run_id}:run"}, json={
        "kind": "run", "run_id": run_id, "scopes": ["approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate"],
        "currency": "INR", "max_amount_minor": 500_000, "ttl_seconds": 600})
    assert r.status_code == 201, r.text
    parent = r.json()
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run_id}:pay:big"}, json={
        "kind": "payment", "parent": parent["certificate"], "scopes": ["payments:initiate"], "payee_id": "payee-bescom",
        "currency": "INR", "max_amount_minor": 500_001, "ttl_seconds": 300})
    assert r.status_code == 422 and _problem(r) == "ceiling_exceeds_parent", r.text
    step("payment sub-agent above the run ceiling refused: ceiling_exceeds_parent")

    # a delegation for another payee, presented with the right token, is a hard deny at the bank
    intent = {"amount": "100.00", "currency": "INR", "mandate_id": "vrp-consent-1", "payee_id": "payee-bescom",
              "reference": "e2e attack", "subject": sub}
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run_id}:pay:other"}, json={
        "kind": "payment", "parent": parent["certificate"], "scopes": ["payments:initiate"], "payee_id": "payee-attacker",
        "currency": "INR", "max_amount_minor": 10_000, "ttl_seconds": 300})
    assert r.status_code == 201, r.text
    r = c.post(f"{BANK}/v1/payments:evaluate", headers={**pay_tok, "Mandate-Delegation": r.json()["header"]}, json={"intent": intent})
    body = r.json()
    assert r.status_code == 200 and not body["allow"] and not body["require_approval"] and "payee_mismatch_delegation" in body["reasons"], r.text
    step("delegation for another payee with the right token: hard deny payee_mismatch_delegation")

    # a matching delegation is accepted, then revoking the run stops it within the staleness bound
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run_id}:pay:good"}, json={
        "kind": "payment", "parent": parent["certificate"], "scopes": ["payments:initiate"], "payee_id": "payee-bescom",
        "currency": "INR", "max_amount_minor": 10_000, "ttl_seconds": 300})
    good = r.json()["header"]
    r = c.post(f"{BANK}/v1/payments:evaluate", headers={**pay_tok, "Mandate-Delegation": good}, json={"intent": intent})
    assert r.status_code == 200 and "payee_mismatch_delegation" not in r.json()["reasons"] and not any(
        x.startswith("delegation") for x in r.json()["reasons"]), r.text
    # the gateway (enforce) lets the run certificate read mail, and refuses a read without one
    r = c.get(f"{GATEWAY}/v1/mail/messages", params={"q": "bescom", "max": 1}, headers={**mail_tok, "Mandate-Delegation": parent["header"]})
    assert r.status_code == 200, r.text
    r = c.get(f"{GATEWAY}/v1/mail/messages", params={"q": "bescom", "max": 1}, headers=mail_tok)
    assert r.status_code == 403 and _problem(r) == "delegation_missing", r.text
    step("gateway: the run certificate reads mail; the same token without a delegation is refused (delegation_missing)")
    r = c.post(f"{TRUST}/v1/revocations", headers={**revoke, "Idempotency-Key": f"{run_id}:revoke"},
               json={"by": "run_id", "value": run_id, "reason": "e2e kill"})
    assert r.status_code == 200 and len(r.json()["serials"]) >= 3, r.text
    t0 = time.monotonic()
    while True:
        r = c.post(f"{BANK}/v1/payments:evaluate", headers={**pay_tok, "Mandate-Delegation": good}, json={"intent": intent})
        if r.status_code == 403 and "delegation_revoked" in _reasons(r):
            break
        assert time.monotonic() - t0 < STALENESS, f"still accepted {STALENESS} s after revocation: {r.text}"
        time.sleep(0.5)
    step(f"run revoked: its payment sub-agent rejected after {time.monotonic() - t0:.1f} s (bound {STALENESS} s), delegation_revoked")
    while True:  # the gateway's cache is independent of the bank's
        r = c.get(f"{GATEWAY}/v1/mail/messages", params={"q": "bescom", "max": 1}, headers={**mail_tok, "Mandate-Delegation": parent["header"]})
        if r.status_code == 403 and _problem(r) == "delegation_revoked":
            break
        assert time.monotonic() - t0 < STALENESS, f"gateway still serves mail {STALENESS} s after revocation: {r.text}"
        time.sleep(0.5)
    took = time.monotonic() - t0
    prompts = len(httpx.get("http://127.0.0.1:59000/_inspect").json().get("whatsapp", []))
    r = c.post(f"{GATEWAY}/v1/approvals", headers={**apv_tok, "Mandate-Delegation": parent["header"], "Idempotency-Key": f"{run_id}:approval"},
               json={"correlation_id": run_id, "intent": intent, "display": {"payee_name": "BESCOM", "masked_account": "XXXX1234"}})
    assert r.status_code == 403 and _problem(r) == "delegation_revoked", r.text
    assert len(httpx.get("http://127.0.0.1:59000/_inspect").json().get("whatsapp", [])) == prompts, "an approval prompt was sent"
    step(f"revoked run at the gateway: mail read refused after {took:.1f} s, approval request refused, no prompt sent (delegation_revoked)")

    # expiry: a short-lived payment certificate is rejected once expired; renewal and re-issue work
    run2 = run_id + "x"
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run2}:run"}, json={
        "kind": "run", "run_id": run2, "scopes": ["payments:initiate"], "currency": "INR", "max_amount_minor": 10_000, "ttl_seconds": 600})
    p2 = r.json()
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run2}:pay:short"}, json={
        "kind": "payment", "parent": p2["certificate"], "scopes": ["payments:initiate"], "payee_id": "payee-bescom",
        "currency": "INR", "max_amount_minor": 10_000, "ttl_seconds": 5})
    short = r.json()["header"]
    time.sleep(5 + 30 + 2)  # ttl plus the 30 s verification leeway
    r = c.post(f"{BANK}/v1/payments:evaluate", headers={**pay_tok, "Mandate-Delegation": short}, json={"intent": intent})
    assert r.status_code == 403 and "delegation_invalid" in _reasons(r) and "expired" in r.json().get("detail", ""), r.text
    r = c.post(f"{TRUST}/v1/agents/{p2['serial']}:renew", headers={**issue, "Idempotency-Key": f"{run2}:renew"})
    assert r.status_code == 201, r.text
    renewed = r.json()
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run2}:pay:2"}, json={
        "kind": "payment", "parent": renewed["certificate"], "scopes": ["payments:initiate"], "payee_id": "payee-bescom",
        "currency": "INR", "max_amount_minor": 10_000, "ttl_seconds": 300})
    r = c.post(f"{BANK}/v1/payments:evaluate", headers={**pay_tok, "Mandate-Delegation": r.json()["header"]}, json={"intent": intent})
    assert r.status_code == 200 and not any(x.startswith("delegation") for x in r.json()["reasons"]), r.text
    step("expired delegation rejected (delegation_invalid, expired); renewal plus a new payment sub-agent accepted")

    # the trust authority's audit chain verifies up to its signed checkpoint
    cp = c.get(f"{TRUST}/v1/audit/checkpoint").text
    payload = json.loads(base64.urlsafe_b64decode(cp.split(".")[1] + "=="))
    with psycopg.connect(f"{PG}/e2e_trust") as db:
        n = db.execute("SELECT count(*) FROM audit_log").fetchone()[0]
    assert payload["count"] <= n and payload["count"] > 0
    step(f"audit checkpoint signed over {payload['count']} entries")

    # the audit log monitor stores that head; the log grows below, before it checks again (ADR D37)
    assert _monitor("init")["result"] == "ok"

    # kill switch: the orchestrator may not revoke a user; the operator may, and new certificates stop
    r = c.post(f"{TRUST}/v1/revocations", headers={**revoke, "Idempotency-Key": f"{run_id}:kill-attempt"},
               json={"by": "sub", "value": sub, "reason": "attempt"})
    assert r.status_code == 403 and _problem(r) == "revoke_not_permitted", r.text
    op = W / "pki" / "trust-operator"
    opc = httpx.Client(verify=spiffe_context(str(op / "svid.pem"), str(op / "svid_key.pem"), str(op / "bundle.pem")), timeout=15)
    op_tok = httpx.post(KC_TOKEN, auth=("mandate-operator", "e2e-operator-secret"), data={
        "grant_type": "client_credentials", "scope": "delegations:revoke delegations:revoke_any"}).raise_for_status().json()["access_token"]
    r = opc.post(f"{TRUST}/v1/revocations", headers={"Authorization": "Bearer " + op_tok, "Idempotency-Key": f"{run_id}:kill"},
                 json={"by": "sub", "value": sub, "reason": "e2e kill switch"})
    assert r.status_code == 200, r.text
    r = c.post(f"{TRUST}/v1/agents", headers={**issue, "Idempotency-Key": f"{run_id}:after-kill"}, json={
        "kind": "run", "run_id": run_id + "k", "scopes": ["notify:send"], "ttl_seconds": 600})
    assert r.status_code == 403 and _problem(r) == "principal_blocked", r.text
    step("orchestrator cannot revoke by sub (revoke_not_permitted); the operator can, and new certificates are refused (principal_blocked)")

    seen = _monitor("check")
    assert seen["result"] == "ok" and seen["tree_size"] > seen["previous_size"], seen
    m = W / "pki" / "audit-monitor"
    mc = httpx.Client(verify=spiffe_context(str(m / "svid.pem"), str(m / "svid_key.pem"), str(m / "bundle.pem")), timeout=15)
    r = mc.get(f"{TRUST}/v1/audit/inclusion", params={"seq": 1, "tree_size": 1})
    assert r.status_code == 403 and _problem(r) == "monitor_read_only", r.text
    step(f"audit monitor: the log grew from {seen['previous_size']} to {seen['tree_size']} entries without a rewrite; it cannot read entries")
