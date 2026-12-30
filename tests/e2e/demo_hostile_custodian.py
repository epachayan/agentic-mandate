"""Hostile-custodian demo (roadmap task 8): the bank agent's database or receipt key is compromised.

The bank agent keeps the evidence and exports it, so this asks what a bundle is worth when its keeper
lies. Each attack changes a genuine bundle the way such an attacker could, and states in advance what
tools/mandate-verify must say about it. Some attacks succeed. Those are the limits of the evidence, and
the demo prints them as such; an attack that goes further than stated fails the demo.

Runs on the e2e stack after demo_rogue_agent.py has exported the paid bill (make demo). The attacks
themselves need no stack: tools/mandate-verify/test_hostile_custodian.py runs them on fake bundles.
Fakes only; the receipt key is the one tests/e2e/run.sh generated.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import pathlib
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "contracts" / "tools"))
from decision_canonical import digest  # noqa: E402

SETTLED, CONTRADICTED, OPEN = "settled", "contradicted", "cannot_be_determined"
DATABASE, KEY = "database", "receipt key"
NEVER = {"bank_ledger_paid": OPEN, "user_understood": OPEN}
Bundle = dict[str, Any]


@dataclass(frozen=True)
class Attack:
    holds: str  # DATABASE: can change or swap stored records, not sign. KEY: also signs as the bank agent
    what: str
    bundle: Bundle
    failures: frozenset[str]  # empty: the bundle verifies, so the attack succeeds
    answers: dict[str, str] = field(default_factory=dict)  # verdicts that must differ from "settled"
    lesson: str = ""


def _decode(token: str, part: int) -> dict[str, Any]:
    text = token.split(".")[part]
    return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def payload(token: str) -> dict[str, Any]:
    return _decode(token, 1)


def forge(token: str, key: ec.EllipticCurvePrivateKey, **over: Any) -> str:
    """The token with some claims changed (None deletes one), signed again under the same header."""
    claims = {k: v for k, v in {**payload(token), **over}.items() if v is not None}
    head, body = _b64(json.dumps(_decode(token, 0)).encode()), _b64(json.dumps(claims).encode())
    r, s = decode_dss_signature(key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{head}.{body}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def reseal(bundle: Bundle, key: ec.EllipticCurvePrivateKey, record: Callable[[dict], object] = lambda r: None, **receipt: Any) -> Bundle:
    """What the holder of the receipt key can do: change the decision record and the receipt, consistently."""
    out = copy.deepcopy(bundle)
    out["decision_evidence"].update({k: receipt[k] for k in ("accepted_at", "intent_hash") if k in receipt})
    record(out["decision_evidence"])
    out["decision_evidence"]["input_hash"] = digest(out["decision_evidence"]["input"])
    out["receipt"] = forge(bundle["receipt"], key, decision_evidence_hash=digest(out["decision_evidence"]), **receipt)
    return out


def without_bank_answer(bundle: Bundle) -> Bundle:
    """The keeper can always leave the external bank's answer out: the bundle is then a version 3 one."""
    return {**{k: v for k, v in copy.deepcopy(bundle).items() if k != "bank_response"}, "version": 3}


def earliest_acceptance(bundle: Bundle) -> int:
    """How far back acceptance can be moved: both agent certificates must have been valid already."""
    certs = [x509.load_der_x509_certificate(base64.urlsafe_b64decode(c + "=" * (-len(c) % 4))) for c in json.loads(bundle["delegation"])]
    return max(int(c.not_valid_before_utc.timestamp()) for c in certs)


def issued_to(bundle: Bundle) -> dict[str, Any] | None:
    """The trust authority's own log entry for the payment certificate, which the bank agent cannot change."""
    serial = payload(bundle["receipt"])["delegation_serial"]
    return next((e for e in bundle["audit"]["entries"] if e["serial"] == serial and e["outcome"] == "ok"), None)


def conflicting(first: str, second: str) -> bool:
    """Two authentic receipts for one payment that report different final outcomes cannot both be true."""
    a, b = payload(first), payload(second)
    return a["jti"] == b["jti"] and a["status"] != b["status"] and "unresolved" not in (a["status"], b["status"])


def attacks(good: Bundle, key: ec.EllipticCurvePrivateKey, intent_hash: Callable[[dict], str]) -> Iterator[Attack]:
    """good: a genuine version 4 bundle of a settled payment that the user approved and the external bank confirmed."""
    changed = copy.deepcopy(good)
    changed["intent"]["payee_id"] = "payee-attacker"
    yield Attack(DATABASE, "changes the payee in the stored payment", changed,
                 frozenset({"intent_mismatch", "certificate_invalid", "decision_evidence_mismatch"}),
                 {"records_bound": CONTRADICTED, "gateway_approval": OPEN, "delegated_authority": OPEN, "unrevoked_at_acceptance": OPEN,
                  "issuance_in_history": OPEN, "decision_record": OPEN, "recorded_paid": OPEN, "bank_confirmed_paid": OPEN},
                 "caught: the receipt and the approval sign the intent")
    dropped = {**copy.deepcopy(good), "approval_assertion": None}
    yield Attack(DATABASE, "deletes the user's approval", dropped, frozenset({"assertion_missing"}),
                 {"records_bound": OPEN, "gateway_approval": OPEN}, "caught: the receipt names the approval")
    edited = copy.deepcopy(good)
    edited["decision_evidence"]["decision"]["reasons"] = []
    yield Attack(DATABASE, "edits the stored policy decision", edited, frozenset({"decision_evidence_mismatch"}),
                 {"records_bound": OPEN, "decision_record": OPEN}, "caught: the receipt signs the record's digest")
    # Signed here to stand for the interim receipt that the bank agent itself signs while an outcome is unknown.
    interim = {**copy.deepcopy(good), "receipt": forge(good["receipt"], key, status="unresolved")}
    yield Attack(DATABASE, "puts back an earlier, genuine 'unresolved' receipt", interim, frozenset({"bank_response_mismatch"}), {"recorded_paid": OPEN},
                 "caught: the external bank's signed answer says that it was completed")
    yield Attack(DATABASE, "does the same and hides the external bank's answer", without_bank_answer(interim), frozenset(),
                 {"recorded_paid": OPEN, "bank_confirmed_paid": OPEN},
                 "NOT caught: the evidence says 'cannot be determined'; only someone who kept the final receipt can show it")

    other = {**good["intent"], "payee_id": "payee-attacker"}
    moved = reseal(good, key, lambda r: r["input"]["intent"].update(payee_id="payee-attacker"), intent_hash=intent_hash(other))
    moved["intent"] = other
    yield Attack(KEY, "signs a receipt for another payee", moved, frozenset({"intent_mismatch", "certificate_invalid"}),
                 {"records_bound": CONTRADICTED, "gateway_approval": CONTRADICTED, "delegated_authority": CONTRADICTED},
                 "caught: the gateway's approval and the trust authority's certificate name the payee")
    approval = {**copy.deepcopy(good), "approval_assertion": forge(good["approval_assertion"], key, decision="rejected")}
    yield Attack(KEY, "signs the user's answer itself", approval, frozenset({"assertion_invalid"}),
                 {"records_bound": OPEN, "gateway_approval": OPEN}, "caught: only the gateway's key signs approvals")
    yield Attack(KEY, "moves acceptance back by a day", {**reseal(good, key, accepted_at=good["accepted_at"] - 86400), "accepted_at": good["accepted_at"] - 86400},
                 frozenset({"certificate_invalid", "assertion_invalid"}), {"gateway_approval": CONTRADICTED, "delegated_authority": CONTRADICTED},
                 "caught: the certificates and the approval did not exist yet")

    failed = reseal(good, key, status="failed")
    yield Attack(KEY, "signs 'failed' for the payment that was made", failed, frozenset({"bank_response_mismatch"}),
                 {"recorded_paid": CONTRADICTED}, "caught: the external bank signed that it was completed")
    yield Attack(KEY, "does the same and hides the external bank's answer", without_bank_answer(failed), frozenset(),
                 {"recorded_paid": CONTRADICTED, "bank_confirmed_paid": OPEN},
                 "NOT caught by the bundle, but 'the bank confirmed it' stays open; the bank can still be asked")

    def no_approval(record: dict) -> None:
        record["decision"].update(require_approval=False, reasons=[])
        record["input"]["approval"].update(present=False, valid=False)

    unasked = reseal(good, key, no_approval, approval_jti=None)
    unasked["approval_assertion"] = None
    yield Attack(KEY, "claims that no approval was needed, and drops it", unasked, frozenset(), {"gateway_approval": OPEN},
                 "NOT caught, but the approval question stays open; the gateway still has its own record")

    def other_reasons(record: dict) -> None:
        record["decision"]["reasons"] = ["invented_reason"]
        record["extraction_claim"] = {"source": "orchestrator_claim", "availability": "unavailable", "reason": "not_supplied"}

    yield Attack(KEY, "invents the policy reasons and removes the model claim", reseal(good, key, other_reasons), frozenset(), {},
                 "NOT caught: 'decision_record' settles what the bank agent signed, not what the policy engine did")
    at = max(earliest_acceptance(good), payload(good["approval_assertion"])["iat"])
    yield Attack(KEY, "moves acceptance back to when the approval was signed", {**reseal(good, key, accepted_at=at), "accepted_at": at}, frozenset(), {},
                 "NOT caught: acceptance time is the bank agent's clock, so a revocation in between could be hidden")
    twice = reseal(good, key, lambda r: r.update(payment_id="pay_second"), jti="pay_second")
    twice["payment_id"] = "pay_second"
    yield Attack(KEY, "reports a second payment under the same approval", twice, frozenset(), {},
                 "NOT caught by one bundle; two bundles with one approval_jti show it")


def problems(attack: Attack, report: Any) -> list[str]:
    """Where mandate-verify's report differs from what the attack states. Empty: exactly as stated."""
    got = {a.question.id: a.verdict for a in report.answers}
    want = {q: {**NEVER, **attack.answers}.get(q, SETTLED) for q in got}
    out = [] if report.kinds() == attack.failures else [f"failures {sorted(report.kinds())}, expected {sorted(attack.failures)}"]
    return out + [f"{q} is {got[q]}, expected {want[q]}" for q in got if got[q] != want[q]]


def main() -> int:
    import evidence

    import mandate_verify

    w = pathlib.Path(os.environ.get("E2E_DIR", "/tmp/e2e"))
    saved = w / "demo-evidence"
    files = {"bundle": saved / "bundle.json", "gateway": saved / "gateway-jwks.json", "bank": saved / "bank-jwks.json",
             "trust": saved / "trust-jwks.json", "aspsp": w / "keys" / "aspsp-jwks.json", "trust_bundle": w / "pki" / "delegation" / "bundle.pem"}
    good = json.loads(files["bundle"].read_text(encoding="utf-8"))
    key = serialization.load_pem_private_key((w / "keys" / "receipt.pem").read_bytes(), password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    failed: list[str] = []

    def check(ok: bool, what: str, detail: object = "") -> None:
        print(f"   {'ok  ' if ok else 'FAIL'} {what}" + (f"  [{detail}]" if not ok else ""))
        if not ok:
            failed.append(what)

    print("\n== the genuine bundle, before anyone touches it")
    check(not evidence.verify(files, good).failures, f"evidence for {good['payment_id']} verifies")
    holds = ""
    for attack in attacks(good, key, mandate_verify.intent_hash):
        if attack.holds != holds:
            holds = attack.holds
            print(f"\n== the attacker holds the bank agent's {holds}")
        report = evidence.verify(files, attack.bundle)
        wrong = problems(attack, report)
        check(not wrong, f"{attack.what}: {', '.join(sorted(attack.failures)) or 'every check passes'}", "; ".join(wrong))
        for question, verdict in attack.answers.items():
            print(f"   .      {question}: {verdict.replace('_', ' ')}")
        print(f"   .      {attack.lesson}")

    print("\n== what still stands outside the bank agent")
    entry = issued_to(good)
    check(entry is not None and entry["detail"].get("payee_id") == good["intent"]["payee_id"],
          "the trust authority's log names the payee of the payment certificate, even if the bank agent deletes the payment", entry)
    check(conflicting(good["receipt"], forge(good["receipt"], key, status="failed")),
          "a receipt kept by someone else exposes a later one with another outcome")
    print("   .    cannot be determined from a bundle: whether the money moved, when the bank agent really accepted the payment,")
    print("   .    and whether the bank agent has shown every payment, or the latest receipt")
    print()
    if failed:
        print(f"CUSTODIAN DEMO FAIL: {len(failed)} expectation(s) not met: " + "; ".join(failed))
        return 1
    print("CUSTODIAN DEMO PASS: the evidence held, and gave way, exactly where stated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
