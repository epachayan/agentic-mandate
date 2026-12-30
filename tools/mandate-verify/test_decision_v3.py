"""Version 3 acceptance record, legacy compatibility and adversarial signed mutations."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "contracts" / "tools"))

from decision_canonical import digest
from test_merkle_v2 import World2

import mandate_verify as mv


class EvidenceV3Test(unittest.TestCase):
    def setUp(self) -> None:
        self.world = World2()

    def bundle(self) -> dict:
        b = self.world.bundle()
        amount = b["intent"]["amount"]
        major, minor = amount.split(".")
        value = int(major) * 100 + int(minor)
        inventory = [{"path": "data.json", "sha256": "A" * 43},
                     {"path": "payments.rego", "sha256": "B" * 43}]
        policy_hash = digest(inventory)
        policy_input = {
            "now": "2026-11-07T10:00:00Z", "actor": {"client_id": "mandate-agent"},
            "subject": b["intent"]["subject"], "scopes": ["payments:initiate"],
            "intent": {"amount_minor": value, "currency": b["intent"]["currency"], "payee_id": b["intent"]["payee_id"]},
            "payee": {"registered": True, "status": "active", "prior_payments": 0},
            "mandate": {"status": "authorised", "currency": "INR", "max_individual_minor": 1_000_000,
                        "period_limit_minor": 5_000_000, "period_spent_minor": 0},
            "approval": {"present": True, "valid": True},
        }
        record = {
            "version": 1, "payment_id": b["payment_id"], "subject": b["intent"]["subject"],
            "intent_hash": mv.intent_hash(b["intent"]), "accepted_at": b["accepted_at"],
            "query_path": "v1/data/mandate/payments/decision", "policy_hash": policy_hash, "inventory": inventory,
            "provenance": {"version": "1.10.1", "bundles": {"mandate": {"revision": policy_hash}}},
            "decision_id": None, "input": policy_input, "input_hash": digest(policy_input),
            "evaluated_at": policy_input["now"],
            "decision": {"allow": True, "require_approval": True, "reasons": ["first_payment_to_payee"]},
            "commit_checks": {"accepted": True, "mandate": {"status": "authorised", "currency": "INR",
                              "max_individual_minor": 1_000_000, "period_limit_minor": 5_000_000,
                              "period_spent_minor": 0}},
            "extraction_claim": {"source": "orchestrator_claim", "availability": "unavailable", "reason": "not_supplied"},
        }
        b["version"] = 3
        b["decision_evidence"] = record
        self.resign(b)
        return b

    def resign(self, bundle: dict) -> None:
        record = bundle["decision_evidence"]
        bundle["receipt"] = self.world.receipt(decision_evidence_version=1, decision_evidence_hash=digest(record))

    def test_valid_and_legacy(self) -> None:
        b = self.bundle()
        self.assertEqual(self.world.run(b).failures, [])
        self.assertTrue(any("unavailable" in note for note in self.world.run(b).notes))
        old = self.world.bundle()
        self.assertEqual(self.world.run(old).failures, [])
        old["decision_evidence"] = b["decision_evidence"]
        self.assertIn("decision_evidence_mismatch", self.world.run(old).kinds())
        supplied = self.bundle()
        supplied["decision_evidence"]["extraction_claim"] = {
            "source": "orchestrator_claim", "availability": "supplied", "configured_model": "model-v1",
            "reported_model": None, "provider_request_id": None, "prompt_hash": "A" * 43,
        }
        self.resign(supplied)
        self.assertEqual(self.world.run(supplied).failures, [])

    def test_missing_and_digest(self) -> None:
        b = self.bundle()
        del b["decision_evidence"]
        self.assertIn("decision_evidence_missing", self.world.run(b).kinds())
        b = self.bundle()
        b["receipt"] = self.world.receipt(decision_evidence_version=1)
        self.assertIn("decision_evidence_missing", self.world.run(b).kinds())
        b = self.bundle()
        b["decision_evidence"]["input"]["subject"] = "another user"
        self.assertIn("decision_evidence_mismatch", self.world.run(b).kinds())

    def test_signed_semantic_mutations(self) -> None:
        cases = [
            lambda r: r.update(payment_id="pay_other"),
            lambda r: r.update(query_path="wrong"),
            lambda r: r["inventory"][0].update(sha256="C" * 43),
            lambda r: r["provenance"]["bundles"].update(extra={"revision": r["policy_hash"]}),
            lambda r: r["input"].update(subject="someone else"),
            lambda r: r["input"]["intent"].update(amount_minor=1),
            lambda r: r["decision"].update(allow=False),
            lambda r: r["commit_checks"]["mandate"].update(period_spent_minor=5_000_000),
            lambda r: r["extraction_claim"].update(reason="invented"),
            lambda r: r.update(decision_id=42),
            lambda r: r["input"]["payee"].update(prior_payments="many"),
            lambda r: r["input"]["mandate"].update(period_limit_minor=False),
            lambda r: r["input"].update(delegation={"mode": "enforce", "present": True}),
            lambda r: r["input"].update(email_body="hidden"),
            lambda r: r["commit_checks"].update(accepted=False),
            lambda r: r["commit_checks"]["mandate"].update(max_individual_minor=0),
            lambda r: r["decision"].update(require_approval="yes"),
            lambda r: r["extraction_claim"].update(availability="supplied"),
            lambda r: r.update(accepted_at=r["accepted_at"] + 1),
        ]
        for i, mutate in enumerate(cases):
            with self.subTest(rule=i):
                b = self.bundle()
                mutate(b["decision_evidence"])
                if i in (4, 5, 10, 11, 12, 13):
                    b["decision_evidence"]["input_hash"] = digest(b["decision_evidence"]["input"])
                self.resign(b)
                self.assertIn("decision_evidence_mismatch", self.world.run(b).kinds())

