"""The attacks of tests/e2e/demo_hostile_custodian.py on fake bundles, without the e2e stack.

    python -m unittest discover -s tools/mandate-verify -v
"""

from __future__ import annotations

import copy
import dataclasses
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests" / "e2e"))
import demo_hostile_custodian as demo
import test_decision_v3

import mandate_verify as mv


class HostileCustodianTest(unittest.TestCase):
    def setUp(self) -> None:
        v3 = test_decision_v3.EvidenceV3Test("test_valid_and_legacy")
        v3.setUp()
        self.world, self.good = v3.world, v3.bundle()
        self.attacks = list(demo.attacks(self.good, self.world.bank.key, mv.intent_hash))

    def test_each_attack_ends_as_stated(self) -> None:
        self.assertEqual(self.world.run(self.good).failures, [])
        for attack in self.attacks:
            with self.subTest(attack.what):
                self.assertEqual(demo.problems(attack, self.world.run(attack.bundle)), [])
                self.assertNotEqual(attack.bundle, self.good)
                self.assertEqual(attack.lesson.startswith("NOT caught"), not attack.failures)

    def test_a_result_that_differs_from_the_statement_is_reported(self) -> None:
        genuine = self.world.run(self.good)
        for attack in self.attacks:
            if attack.failures or attack.answers:
                with self.subTest(attack.what):
                    self.assertTrue(demo.problems(attack, genuine))
            with self.subTest(attack.what, only="failures"):
                misstated = dataclasses.replace(attack, failures=attack.failures ^ {"receipt_invalid"})
                self.assertEqual(len(demo.problems(misstated, self.world.run(attack.bundle))), 1)

    def test_the_attacks_leave_the_genuine_bundle_alone(self) -> None:
        before = copy.deepcopy(self.good)
        list(demo.attacks(self.good, self.world.bank.key, mv.intent_hash))
        self.assertEqual(self.good, before)

    def test_what_stands_outside_the_bank_agent(self) -> None:
        entry = demo.issued_to(self.good)
        assert entry is not None
        self.assertEqual((entry["action"], entry["detail"]["kind"]), ("issue", "payment"))
        failed = demo.forge(self.good["receipt"], self.world.bank.key, status="failed")
        self.assertTrue(demo.conflicting(self.good["receipt"], failed))
        self.assertFalse(demo.conflicting(self.good["receipt"], self.good["receipt"]))
        interim = demo.forge(self.good["receipt"], self.world.bank.key, status="unresolved")
        self.assertFalse(demo.conflicting(interim, self.good["receipt"]))


if __name__ == "__main__":
    unittest.main()
