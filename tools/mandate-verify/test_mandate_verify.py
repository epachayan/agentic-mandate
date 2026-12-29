"""Tests for mandate-verify: one valid bundle, and one broken bundle per failure type.

The delegation is a golden vector's payment chain (contracts/testdata/delegation-vectors.json); the
gateway, bank and trust authority keys are generated per run, so no key material is committed.

    python -m unittest discover -s tools/mandate-verify -v
"""

from __future__ import annotations

import base64
import copy
import json
import os
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mandate_verify as mv

VECTORS = Path(__file__).resolve().parents[2] / "contracts" / "testdata" / "delegation-vectors.json"


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class Signer:
    def __init__(self, kid: str) -> None:
        self.kid, self.key = kid, ec.generate_private_key(ec.SECP256R1())

    def jwks(self) -> dict:
        n = self.key.public_key().public_numbers()
        return {"keys": [{"kty": "EC", "crv": "P-256", "kid": self.kid, "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}]}

    def keys(self) -> dict:
        return mv.load_jwks_obj(self.jwks())

    def sign(self, typ: str, payload: dict) -> str:
        h = b64(json.dumps({"alg": "ES256", "typ": typ, "kid": self.kid}).encode())
        p = b64(json.dumps(payload).encode())
        r, s = decode_dss_signature(self.key.sign(f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA256())))
        return f"{h}.{p}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def at_text(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).strftime("%Y-%m-%dT%H:%M:%S.") + "123456Z"


class World:
    """A consistent payment: run and payment certificates, approval, receipt and an audit segment."""

    def __init__(self) -> None:
        data = json.loads(VECTORS.read_text(encoding="utf-8"))
        v = next(x for x in data["vectors"] if x["id"] == "accept_payment")
        self.trust_bundle = data["trust_bundle_pem"]
        self.v = v
        self.gateway, self.bank, self.trust = Signer("gw1"), Signer("bank1"), Signer("ta1")
        self.serials = mv.chain_serials(v["header"])  # payment, run, intermediate
        pay = v["request"]["payment"]
        self.now = v["now"]
        self.intent = {"amount": f"{pay['amount_minor'] // 100}.{pay['amount_minor'] % 100:02d}", "currency": pay["currency"], "mandate_id": "vrp-1",
                       "payee_id": pay["payee_id"], "reference": "BESCOM Oct 2026", "subject": v["token_sub"]}
        self.claims = mv.delegation_ref.verify(v["header"], self.trust_bundle, self.now, {"serials": [], "issued_at": self.now}, v["peer_spiffe_id"],
                                               v["token_sub"], v["request"]).claims

    def entry_specs(self) -> list[dict]:
        c = self.claims
        base = {"workload": c["workload"], "client_id": "mandate-agent", "sub": c["sub"], "run_id": c["run_id"]}
        return [
            {**base, "action": "issue", "outcome": "ok", "serial": self.serials[1], "detail": {"kind": "run"}, "t": self.now - 120},
            {**base, "action": "issue", "outcome": "deny", "serial": "", "detail": {"type": "ceiling_exceeds_parent"}, "t": self.now - 90},
            {**base, "action": "issue", "outcome": "ok", "serial": self.serials[0], "detail": {"kind": "payment", "payee_id": "p<&>"}, "t": self.now - 60},
            {**base, "action": "revoke", "outcome": "ok", "serial": "", "detail": {"by": "run_id", "value": c["run_id"], "reason": "done"}, "t": self.now + 600},
        ]

    def chain(self, specs: list[dict], first_seq: int = 41) -> list[dict]:
        prev = bytes(range(32))  # the segment starts in the middle of the log
        out = []
        for i, s in enumerate(specs):
            e = {"seq": first_seq + i, "at": at_text(s["t"]), "action": s["action"], "outcome": s["outcome"], "workload": s["workload"],
                 "client_id": s["client_id"], "sub": s["sub"], "run_id": s["run_id"], "serial": s["serial"], "detail": s["detail"],
                 "prev_hash": b64(prev)}
            h = mv.entry_hash(prev, e)
            e["entry_hash"] = b64(h)
            out.append(e)
            prev = h
        return out

    def checkpoint(self, entries: list[dict], signer: Signer | None = None, **extra) -> str:
        p = {"iss": mv.TRUST_ISS, "head_hash": entries[-1]["entry_hash"], "count": entries[-1]["seq"], "at": self.now + 700, **extra}
        return (signer or self.trust).sign("mandate-checkpoint+jwt", p)

    def assertion(self, **over) -> str:
        p = {"iss": mv.GATEWAY_ISS, "aud": "bank-agent", "sub": self.intent["subject"], "jti": "apv_1", "iat": self.now - 30, "exp": self.now + 870,
             "intent_hash": mv.intent_hash(self.intent), "decision": "approved", "amr": ["whatsapp_reply"], **over}
        return self.gateway.sign("mandate-approval+jwt", p)

    def receipt(self, signer: Signer | None = None, **over) -> str:
        p = {"iss": mv.BANK_ISS, "sub": self.intent["subject"], "jti": "pay_1", "iat": self.now + 5, "intent_hash": mv.intent_hash(self.intent),
             "status": "settled", "bank_payment_id": "b-1", "end_to_end_id": "e2e-1", "approval_jti": "apv_1", "accepted_at": self.now,
             "delegation_serial": self.serials[0], **over}
        return (signer or self.bank).sign("mandate-receipt+jwt", p)

    def bundle(self) -> dict:
        entries = self.chain(self.entry_specs())
        return {"version": 1, "payment_id": "pay_1", "intent": dict(self.intent), "accepted_at": self.now, "peer_spiffe_id": self.v["peer_spiffe_id"],
                "delegation": self.v["header"], "approval_assertion": self.assertion(), "receipt": self.receipt(),
                "audit": {"entries": entries, "checkpoint": self.checkpoint(entries)}}

    def run(self, bundle: dict) -> mv.Report:
        return mv.verify(bundle, self.trust_bundle, {self.gateway.kid: self.gateway.key.public_key()}, {self.bank.kid: self.bank.key.public_key()},
                         {self.trust.kid: self.trust.key.public_key()})


class MandateVerifyTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.w = World()

    def assertFails(self, bundle: dict, kind: str) -> None:
        rep = self.w.run(bundle)
        self.assertIn(kind, rep.kinds(), f"expected {kind}, got {rep.failures}")

    def test_valid_bundle_verifies(self):
        rep = self.w.run(self.w.bundle())
        self.assertEqual(rep.failures, [])
        self.assertGreaterEqual(len(rep.passed), 5)

    def test_bundle_malformed(self):
        for mutate in (lambda b: b.pop("receipt"), lambda b: b.update(version=2), lambda b: b["intent"].pop("reference"),
                       lambda b: b["audit"]["entries"][0].pop("detail"), lambda b: b.update(accepted_at="soon")):
            b = self.w.bundle()
            mutate(b)
            self.assertEqual(self.w.run(b).kinds(), {"bundle_malformed"})

    def test_receipt_invalid(self):
        b = self.w.bundle()
        b["receipt"] = self.w.receipt(signer=Signer("bank1"))  # same kid, another key
        self.assertFails(b, "receipt_invalid")
        b["receipt"] = self.w.receipt(jti="pay_2")
        self.assertFails(b, "receipt_invalid")

    def test_unresolved_is_not_reported_as_an_outcome(self):
        b = self.w.bundle()
        b["receipt"] = self.w.receipt(status="unresolved", reason="outcome_unknown")
        rep = self.w.run(b)
        self.assertEqual(rep.failures, [])
        self.assertTrue(any("not determined" in n for n in rep.notes), rep.notes)
        self.assertEqual(self.w.run(self.w.bundle()).notes, [])  # a settled payment leaves nothing open

    def test_operator_resolution_is_named_and_complete(self):
        b = self.w.bundle()
        b["receipt"] = self.w.receipt(status="failed", reason="not_found_at_bank", resolved_by="operator", bank_reference="CASE 1")
        rep = self.w.run(b)
        self.assertEqual(rep.failures, [])
        self.assertTrue(any("operator" in n and "CASE 1" in n for n in rep.notes), rep.notes)
        for over in ({"resolved_by": "operator"}, {"bank_reference": "CASE 1"}, {"resolved_by": "agent", "bank_reference": "CASE 1"},
                     {"resolved_by": "operator", "bank_reference": "CASE 1", "status": "unresolved"}):
            b["receipt"] = self.w.receipt(**over)
            self.assertFails(b, "receipt_invalid")

    def test_assertion_missing(self):
        b = self.w.bundle()
        b["approval_assertion"] = None
        self.assertEqual(self.w.run(b).kinds(), {"assertion_missing"})

    def test_assertion_invalid(self):
        for over in ({"decision": "rejected"}, {"aud": "gateway"}, {"exp": self.w.now - 60, "iat": self.w.now - 960}):
            b = self.w.bundle()
            b["approval_assertion"] = self.w.assertion(**over)
            self.assertFails(b, "assertion_invalid")

    def test_intent_mismatch(self):
        b = self.w.bundle()
        b["intent"]["reference"] = "something else"
        self.assertEqual(self.w.run(b).kinds(), {"intent_mismatch"})

    def test_sub_mismatch(self):
        b = self.w.bundle()
        b["approval_assertion"] = self.w.assertion(sub="someone-else")
        self.assertEqual(self.w.run(b).kinds(), {"sub_mismatch"})

    def test_approval_mismatch(self):
        b = self.w.bundle()
        b["approval_assertion"] = self.w.assertion(jti="apv_other")
        self.assertEqual(self.w.run(b).kinds(), {"approval_mismatch"})

    def test_delegation_mismatch(self):
        b = self.w.bundle()
        b["receipt"] = self.w.receipt(delegation_serial=self.w.serials[1])  # the run certificate, not the payment one
        self.assertEqual(self.w.run(b).kinds(), {"delegation_mismatch"})
        b["receipt"] = self.w.receipt(accepted_at=self.w.now - 1)
        self.assertEqual(self.w.run(b).kinds(), {"delegation_mismatch"})

    def test_certificate_invalid(self):
        specs = self.w.entry_specs()
        specs[3]["t"] = self.w.now - 10  # the run was revoked before the payment was accepted
        entries = self.w.chain(specs)
        b = self.w.bundle()
        b["audit"] = {"entries": entries, "checkpoint": self.w.checkpoint(entries)}
        rep = self.w.run(b)
        self.assertEqual(rep.kinds(), {"certificate_invalid"})
        self.assertIn("revoked", rep.failures[0][1])
        b = self.w.bundle()
        b["peer_spiffe_id"] = "spiffe://mandate.internal/ns/mandate/sa/bank-agent"
        self.assertEqual(self.w.run(b).kinds(), {"certificate_invalid"})

    def test_audit_chain_broken(self):
        for mutate in (lambda es: es[2]["detail"].update(payee_id="other"), lambda es: es.pop(1),
                       lambda es: es[1].update(prev_hash=es[0]["prev_hash"])):
            b = self.w.bundle()
            mutate(b["audit"]["entries"])
            self.assertIn("audit_chain_broken", self.w.run(b).kinds())

    def test_checkpoint_invalid(self):
        b = self.w.bundle()
        es = b["audit"]["entries"]
        b["audit"]["checkpoint"] = self.w.checkpoint(es, signer=Signer("ta1"))
        self.assertEqual(self.w.run(b).kinds(), {"checkpoint_invalid"})
        b["audit"]["checkpoint"] = self.w.checkpoint(es, count=es[-1]["seq"] + 1)
        self.assertEqual(self.w.run(b).kinds(), {"checkpoint_invalid"})

    def test_issuance_not_logged(self):
        specs = [s for s in self.w.entry_specs() if s["serial"] != self.w.serials[0]]
        entries = self.w.chain(specs)
        b = self.w.bundle()
        b["audit"] = {"entries": entries, "checkpoint": self.w.checkpoint(entries)}
        self.assertEqual(self.w.run(b).kinds(), {"issuance_not_logged"})

    def test_renewed_parent_counts_as_logged(self):
        """A run certificate renewed during a long approval wait is logged as "renew": that entry is
        its issuance, so the bundle for a payment made under it verifies."""
        specs = [{**s, "action": "renew"} if s["serial"] == self.w.serials[1] else s for s in self.w.entry_specs()]
        entries = self.w.chain(specs)
        b = self.w.bundle()
        b["audit"] = {"entries": entries, "checkpoint": self.w.checkpoint(entries)}
        self.assertEqual(self.w.run(b).kinds(), set())

    def test_refused_renewal_is_not_an_issuance(self):
        specs = [{**s, "action": "renew", "outcome": "deny"} if s["serial"] == self.w.serials[1] else s for s in self.w.entry_specs()]
        entries = self.w.chain(specs)
        b = self.w.bundle()
        b["audit"] = {"entries": entries, "checkpoint": self.w.checkpoint(entries)}
        self.assertEqual(self.w.run(b).kinds(), {"issuance_not_logged"})

    def test_go_json_escaping_in_entry_hash(self):
        """Audit detail values are hashed as Go's encoding/json writes them (<, >, & escaped)."""
        e = self.w.chain(self.w.entry_specs())[2]
        self.assertIn(b'"payee_id":"p\\u003c\\u0026\\u003e"', mv.entry_canonical(e))

    def test_go_issued_audit_proof_verifies(self):
        """Interop: a proof the Go trust authority served (written by its tests) chains and its checkpoint
        signs the last entry, under this tool's hashing."""
        path = VECTORS.parent / "generated" / "trust-audit-proof.json"
        if not path.exists():
            self.skipTest("run the trust-go tests first (make trust)")
        sample = json.loads(path.read_text(encoding="utf-8"))
        keys = mv.load_jwks_obj(sample["trust_jwks"])
        entries = sample["proof"]["entries"]
        prev = mv.b64d(entries[0]["prev_hash"])
        for e in entries:
            self.assertEqual(mv.b64e(mv.entry_hash(prev, e)), e["entry_hash"], f"seq {e['seq']}")
            prev = mv.b64d(e["entry_hash"])
        cp = mv.verify_jws(sample["proof"]["checkpoint"], keys, "mandate-checkpoint+jwt")
        self.assertEqual((cp["count"], cp["head_hash"]), (entries[-1]["seq"], entries[-1]["entry_hash"]))

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "bundle.pem").write_text(self.w.trust_bundle, encoding="utf-8")
            for name, s in (("gw", self.w.gateway), ("bank", self.w.bank), ("trust", self.w.trust)):
                (p / f"{name}.json").write_text(json.dumps(s.jwks()), encoding="utf-8")
            args = ["--trust-bundle", str(p / "bundle.pem"), "--gateway-jwks", str(p / "gw.json"), "--bank-jwks", str(p / "bank.json"),
                    "--trust-jwks", str(p / "trust.json")]
            good = self.w.bundle()
            (p / "good.json").write_text(json.dumps(good), encoding="utf-8")
            bad = copy.deepcopy(good)
            bad["intent"]["amount"] = "1.00"
            (p / "bad.json").write_text(json.dumps(bad), encoding="utf-8")
            with open(os.devnull, "w") as null:
                out, sys.stdout = sys.stdout, null
                try:
                    self.assertEqual(mv.main([str(p / "good.json"), *args]), 0)
                    self.assertEqual(mv.main([str(p / "bad.json"), *args]), 1)
                finally:
                    sys.stdout = out


if __name__ == "__main__":
    unittest.main()
