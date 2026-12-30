"""One bundle per question and verdict (ADR D38), and the rule that missing evidence never settles anything.

    python -m unittest discover -s tools/mandate-verify -v
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_decision_v3
import verdicts
from test_mandate_verify import Signer
from test_merkle_v2 import World2, naive
from verdicts import CONTRADICTED, SETTLED, UNDETERMINED

import mandate_verify as mv

QUESTIONS = ["records_bound", "gateway_approval", "delegated_authority", "unrevoked_at_acceptance", "issuance_in_history",
             "decision_record", "recorded_paid", "bank_confirmed_paid", "bank_ledger_paid", "user_understood"]
# In the bundles of this file, which are versions 1 to 3; test_bank_response.py settles bank_confirmed_paid.
NEVER = {"bank_confirmed_paid", "bank_ledger_paid", "user_understood"}
RECEIPT, APPROVAL = "mandate-receipt+jwt", "mandate-approval+jwt"


def payload(token: str) -> dict:
    return json.loads(mv.b64d(token.split(".")[1]))


class VerdictTest(unittest.TestCase):
    def setUp(self) -> None:
        self.v3 = test_decision_v3.EvidenceV3Test("test_valid_and_legacy")
        self.v3.setUp()
        self.w: World2 = self.v3.world

    # ---- helpers ---------------------------------------------------------------------------------

    def ask(self, bundle: object) -> tuple[dict[str, verdicts.Answer], set[str]]:
        rep = self.w.run(bundle)  # type: ignore[arg-type]
        self.assertEqual([a.question.id for a in rep.answers], QUESTIONS)
        for a in rep.answers:
            self.assertTrue(a.reasons and all(a.reasons), a)
            self.assertTrue(a.verdict == UNDETERMINED or a.question.id not in NEVER, a)
        return {a.question.id: a for a in rep.answers}, rep.kinds()

    def expect(self, bundle: dict, question: str, verdict: str, reason: str, failures: set[str]) -> verdicts.Answer:
        got, kinds = self.ask(bundle)
        self.assertEqual((got[question].verdict, kinds), (verdict, failures), got[question])
        self.assertIn(reason, got[question].reasons)
        return got[question]

    def receipt(self, b: dict, **over: object) -> dict:
        """The bundle with its receipt changed and signed again by the bank; None deletes a claim."""
        b["receipt"] = self.w.bank.sign(RECEIPT, {k: v for k, v in {**payload(b["receipt"]), **over}.items() if v is not None})
        return b

    def approval(self, b: dict, **over: object) -> dict:
        claims = {k: v for k, v in {**payload(b["approval_assertion"]), **over}.items() if v is not None}
        b["approval_assertion"] = self.w.gateway.sign(APPROVAL, claims)
        return b

    def without_approval(self) -> dict:
        b = self.receipt(self.w.bundle(), approval_jti=None)
        b["approval_assertion"] = None
        return b

    def log(self, change: Callable[[list[dict]], object]) -> dict:
        """A version 2 bundle whose log has other entries, correctly chained and signed for."""
        specs = self.w.entry_specs()
        change(specs)
        b = self.w.bundle()
        b["audit"] = self.w.audit(self.w.chain(specs, World2.FIRST))
        return b

    def intent(self, **over: str) -> dict:
        """A payment for another intent, with every signed record agreeing on it."""
        self.w.intent = {**self.w.intent, **over}
        return self.w.bundle()

    def forged_chain(self) -> dict:
        b = self.w.bundle()
        chain = json.loads(b["delegation"])
        der = bytearray(mv.b64d(chain[0]))
        der[-1] ^= 1  # the last byte of the payment certificate's signature
        b["delegation"] = json.dumps([mv.b64e(bytes(der)), *chain[1:]])
        return b

    # ---- one bundle per verdict --------------------------------------------------------------------

    def test_a_complete_bundle_settles_every_answerable_question(self) -> None:
        got, kinds = self.ask(self.v3.bundle())
        self.assertEqual(kinds, set())
        self.assertEqual({q for q, a in got.items() if a.verdict == SETTLED}, set(QUESTIONS) - NEVER)

    def test_records_bound(self) -> None:
        self.expect(self.w.bundle(), "records_bound", SETTLED, "all_records_agree", set())
        without = self.expect(self.without_approval(), "records_bound", SETTLED, "all_records_agree", set())
        self.assertIn("if an approval assertion authenticates", without.question.source)
        self.expect(self.approval(self.w.bundle(), intent_hash="A" * 43), "records_bound", CONTRADICTED, "approval_intent_hash_differs",
                    {"intent_mismatch"})
        self.expect(self.receipt(self.w.bundle(), jti="pay_2"), "records_bound", CONTRADICTED, "receipt_jti_differs", {"receipt_invalid"})
        self.expect(self.receipt(self.w.bundle(), sub=None), "records_bound", UNDETERMINED, "receipt_sub_missing", {"sub_mismatch"})
        self.expect(self.receipt(self.w.bundle(), status="paid"), "records_bound", UNDETERMINED, "receipt_invalid", {"receipt_invalid"})
        b = self.w.bundle()
        b["approval_assertion"] = None  # the receipt names one
        self.expect(b, "records_bound", UNDETERMINED, "approval_missing", {"assertion_missing"})
        self.expect(self.forged_chain(), "records_bound", UNDETERMINED, "delegation_not_authenticated", {"certificate_invalid"})
        b = self.v3.bundle()
        b["decision_evidence"]["payment_id"] = "pay_2"
        self.expect(b, "records_bound", UNDETERMINED, "decision_record_unbound", {"decision_evidence_mismatch"})
        self.expect(self.intent(subject="another-user"), "records_bound", CONTRADICTED, "delegation_sub_differs", {"certificate_invalid"})

    def test_gateway_approval(self) -> None:
        ask = "gateway_approval"
        self.expect(self.w.bundle(), ask, SETTLED, "approved_and_bound", set())
        self.expect(self.approval(self.w.bundle(), decision="rejected"), ask, CONTRADICTED, "gateway_recorded_rejected", {"assertion_invalid"})
        self.expect(self.approval(self.w.bundle(), decision="pending"), ask, UNDETERMINED, "approval_decision_unrecognized",
                    {"assertion_invalid"})
        self.expect(self.approval(self.w.bundle(), decision="rejected", jti=None), ask, UNDETERMINED,
                    "approval_jti_missing", {"assertion_invalid"})
        self.expect(self.approval(self.w.bundle(), decision="rejected", exp=None), ask, UNDETERMINED,
                    "approval_time_missing", {"assertion_invalid"})
        unrelated = self.expect(self.approval(self.w.bundle(), decision="rejected", intent_hash="A" * 43), ask,
                                CONTRADICTED, "approval_intent_hash_differs", {"assertion_invalid"})
        self.assertNotIn("gateway_recorded_rejected", unrelated.reasons)
        now = self.w.now
        self.expect(self.approval(self.w.bundle(), iat=now + 1, exp=now - 1), ask, UNDETERMINED,
                    "approval_time_invalid", set())
        self.expect(self.approval(self.w.bundle(), iat=now - 960, exp=now - 60), ask, CONTRADICTED, "approval_not_valid_at_acceptance",
                    {"assertion_invalid"})
        self.expect(self.without_approval(), ask, UNDETERMINED, "approval_missing", set())  # none was needed: valid, but no approval shown
        b = self.w.bundle()
        b["approval_assertion"] = None
        self.expect(b, ask, UNDETERMINED, "approval_missing", {"assertion_missing"})
        b["approval_assertion"] = Signer("gw1").sign(APPROVAL, {**payload(self.w.assertion()), "decision": "rejected"})
        self.expect(b, ask, UNDETERMINED, "approval_not_authenticated", {"assertion_invalid"})  # not the gateway's rejection
        self.expect(self.approval(self.w.bundle(), aud="gateway", decision="rejected"), ask, UNDETERMINED, "approval_not_authenticated",
                    {"assertion_invalid"})

    def test_delegated_authority(self) -> None:
        ask = "delegated_authority"
        self.expect(self.w.bundle(), ask, SETTLED, "delegation_allows_payment", set())
        limit = self.w.claims["max_amount_minor"]
        for over, reason in (({"amount": f"{limit // 100 + 1}.00"}, "amount_exceeds"), ({"payee_id": "payee-other"}, "payee_mismatch"),
                             ({"currency": "EUR"}, "currency_mismatch"), ({"subject": "another-user"}, "sub_mismatch")):
            with self.subTest(reason):
                self.setUp()
                got, kinds = self.ask(self.intent(**over))
                self.assertIn("certificate_invalid", kinds)
                self.assertEqual((got[ask].verdict, got[ask].reasons), (CONTRADICTED, [reason]))
        self.setUp()
        self.w.now += 400 * 86400  # genuine certificates, long expired
        self.expect(self.w.bundle(), ask, CONTRADICTED, "expired", {"certificate_invalid"})
        self.setUp()
        b = self.w.bundle()
        b["peer_spiffe_id"] = "spiffe://mandate.internal/ns/mandate/sa/bank-agent"  # nobody signed this value
        self.expect(b, ask, UNDETERMINED, "peer_mismatch", {"certificate_invalid"})
        self.expect(self.forged_chain(), ask, UNDETERMINED, "delegation_not_authenticated", {"certificate_invalid"})

    def test_a_genuine_refusal_needs_the_whole_context(self) -> None:
        """Above the ceiling, but the log or the receipt does not verify: no conclusion about authority."""
        over = {"amount": f"{self.w.claims['max_amount_minor'] // 100 + 1}.00"}
        b = self.intent(**over)
        b["audit"]["checkpoint"] = self.w.sth(self.w.tree(b["audit"]["entries"]), signer=Signer("ta1"))
        self.expect(b, "delegated_authority", UNDETERMINED, "audit_not_authenticated", {"certificate_invalid", "checkpoint_invalid"})
        b = self.w.bundle()
        b["receipt"] = self.w.receipt(signer=Signer("bank1"))
        self.expect(b, "delegated_authority", UNDETERMINED, "receipt_not_authenticated", {"certificate_invalid", "receipt_invalid"})

    def test_unrevoked_at_acceptance(self) -> None:
        ask, now, c = "unrevoked_at_acceptance", self.w.now, self.w.claims
        soon = self.log(lambda s: s.insert(3, {**s[3], "t": now + 1}))
        self.expect(soon, ask, SETTLED, "no_revocation_in_segment", set())  # one second after acceptance
        self.expect(self.w.bundle(), ask, SETTLED, "no_revocation_in_segment", set())  # revoked 10 minutes later
        for by, value in (("run_id", c["run_id"]), ("sub", c["sub"]), ("workload", c["workload"]), ("serial", self.w.serials[0]),
                          ("serial", self.w.serials[1]), ("serial", self.w.serials[2])):
            with self.subTest(by=by, value=value[:12]):
                b = self.log(lambda s, by=by, value=value: s.insert(3, {**s[3], "t": now - 1, "detail": {"by": by, "value": value}}))
                self.expect(b, ask, CONTRADICTED, "revoked_at_or_before_acceptance", {"certificate_invalid"})
                self.expect(b, "delegated_authority", CONTRADICTED, "revoked", {"certificate_invalid"})
        other = self.log(lambda s: s.insert(3, {**s[3], "t": now - 1, "detail": {"by": "run_id", "value": "run_other"}}))
        self.expect(other, ask, SETTLED, "no_revocation_in_segment", set())
        refused = self.log(lambda s: s.insert(3, {**s[3], "t": now - 1, "outcome": "deny"}))
        self.expect(refused, ask, SETTLED, "no_revocation_in_segment", set())
        short = self.log(lambda s: s.pop())
        self.expect(short, ask, UNDETERMINED, "audit_does_not_reach_acceptance", {"audit_segment_short"})
        margin = self.log(lambda s: s[3].update(t=now + 10))  # later than acceptance, but inside the 60 s margin
        self.expect(margin, ask, UNDETERMINED, "audit_does_not_reach_acceptance", {"audit_segment_short"})
        forged = self.log(lambda s: s.insert(3, {**s[3], "t": now - 1}))
        forged["audit"]["checkpoint"] = self.w.sth(self.w.tree(forged["audit"]["entries"]), signer=Signer("ta1"))
        self.expect(forged, ask, UNDETERMINED, "audit_not_authenticated", {"certificate_invalid", "checkpoint_invalid"})
        nothing = self.log(lambda s: s.pop(0))
        self.expect(nothing, ask, UNDETERMINED, "issuance_not_logged", {"issuance_not_logged"})
        self.expect(nothing, "delegated_authority", UNDETERMINED, "issuance_not_logged", {"issuance_not_logged"})
        facts = self.w.run(self.w.bundle()).facts
        facts.revoked = None
        self.assertEqual(verdicts.unrevoked(facts).reasons, ["revocations_not_readable"])

    def test_a_log_that_ends_before_acceptance_answers_nothing_about_it(self) -> None:
        """The checks accept a segment that ends at the head; an old head could end before a revocation."""
        def at_head(head_at: int) -> dict:
            entries = self.w.chain(self.w.entry_specs()[:3], World2.FIRST)
            b = self.w.bundle()
            b["audit"] = self.w.audit(entries, entries[-1]["seq"])
            b["audit"]["checkpoint"] = self.w.sth(self.w.tree(entries)[:entries[-1]["seq"]], at=head_at)
            return b

        self.expect(at_head(self.w.now), "unrevoked_at_acceptance", SETTLED, "no_revocation_in_segment", set())
        for ask in ("unrevoked_at_acceptance", "issuance_in_history", "delegated_authority"):
            self.expect(at_head(self.w.now - 1), ask, UNDETERMINED, "audit_does_not_reach_acceptance", set())
        # Within the 30 s allowed for clocks the check passes and only the answer stays open; older fails the check.
        self.expect(at_head(self.w.now - 30), "unrevoked_at_acceptance", UNDETERMINED, "audit_does_not_reach_acceptance", set())
        self.expect(at_head(self.w.now - 31), "unrevoked_at_acceptance", UNDETERMINED, "audit_does_not_reach_acceptance",
                    {"audit_segment_short"})

    def test_issuance_in_history(self) -> None:
        ask = "issuance_in_history"
        self.expect(self.log(lambda s: s[0].update(action="renew")), ask, SETTLED, "both_issuances_logged", set())
        self.expect(self.log(lambda s: s.pop(2)), ask, CONTRADICTED, "issuance_not_logged", {"issuance_not_logged"})
        self.expect(self.log(lambda s: s[0].update(action="renew", outcome="deny")), ask, CONTRADICTED, "issuance_not_logged",
                    {"issuance_not_logged"})
        b = self.w.bundle()
        b["audit"]["inclusion"]["path"].pop()
        self.expect(b, ask, UNDETERMINED, "audit_not_authenticated", {"inclusion_invalid"})
        b = self.w.bundle()
        b["audit"]["entries"][1]["detail"]["type"] = "changed"
        self.expect(b, ask, UNDETERMINED, "audit_not_authenticated", {"audit_chain_broken", "issuance_not_logged"})

    def test_decision_record(self) -> None:
        ask = "decision_record"
        a = self.expect(self.v3.bundle(), ask, SETTLED, "accepting_decision_recorded", set())
        self.assertEqual(a.details["extraction_claim"]["source"], "orchestrator_claim")
        b = self.v3.bundle()
        b["decision_evidence"]["decision"]["allow"] = False
        self.expect(b, ask, UNDETERMINED, "decision_record_not_bound_to_receipt", {"decision_evidence_mismatch"})  # altered, not denied
        self.v3.resign(b)
        self.expect(b, ask, CONTRADICTED, "decision_record_inconsistent", {"decision_evidence_mismatch"})  # the bank signed a denial
        self.expect(self.w.bundle(), ask, UNDETERMINED, "bundle_version_has_no_decision_record", set())
        b = self.v3.bundle()
        del b["decision_evidence"]
        self.expect(b, ask, UNDETERMINED, "decision_record_missing", {"decision_evidence_missing"})

    def test_recorded_paid(self) -> None:
        ask = "recorded_paid"
        a = self.expect(self.w.bundle(), ask, SETTLED, "receipt_settled", set())
        self.assertEqual((a.details["stated_by"], a.details["receipt_issued_at"]), ("bank_agent", self.w.now + 5))
        operator = {"resolved_by": "operator", "bank_reference": "CASE 1"}
        a = self.expect(self.receipt(self.w.bundle(), **operator), ask, SETTLED, "receipt_settled", set())
        self.assertEqual((a.details["stated_by"], a.details["bank_reference"]), ("operator", "CASE 1"))
        self.expect(self.receipt(self.w.bundle(), status="rejected"), ask, CONTRADICTED, "receipt_rejected", set())
        a = self.expect(self.receipt(self.w.bundle(), status="failed", reason="not_found_at_bank", **operator), ask, CONTRADICTED,
                        "receipt_failed", set())
        self.assertEqual(a.details["stated_by"], "operator")
        self.expect(self.receipt(self.w.bundle(), status="unresolved"), ask, UNDETERMINED, "receipt_unresolved", set())
        self.expect(self.receipt(self.w.bundle(), resolved_by="operator"), ask, UNDETERMINED, "receipt_invalid", {"receipt_invalid"})
        self.assertIsNone(self.ask(self.receipt(self.w.bundle(), iat=None))[0][ask].details["receipt_issued_at"], "no invented time")
        b = self.w.bundle()
        b["receipt"] = self.w.receipt(signer=Signer("bank1"), status="failed")
        self.expect(b, ask, UNDETERMINED, "receipt_not_authenticated", {"receipt_invalid"})

    def test_ledger_and_understanding_are_never_answered(self) -> None:
        """The strongest evidence in either direction; ask() also asserts this for every other bundle here."""
        shown = {"display": {"payee_name": "BESCOM", "account": "XXXXXXXX1234"}, "amr": ["whatsapp_reply"]}
        for b in (self.v3.bundle(), self.receipt(self.w.bundle(), status="failed"), self.approval(self.w.bundle(), **shown),
                  self.approval(self.w.bundle(), decision="rejected", **shown), self.without_approval()):
            got, _ = self.ask(b)
            self.assertEqual(got["bank_ledger_paid"].reasons, ["external_ledger_evidence_unavailable"])
            self.assertEqual(got["user_understood"].reasons, ["comprehension_evidence_unavailable"])

    # ---- missing evidence never settles, and never contradicts ----------------------------------------

    def test_deleting_a_required_fact_leaves_the_question_open(self) -> None:
        everything = set(QUESTIONS) - NEVER
        cases = [(self.receipt, name, everything) for name in ("jti", "intent_hash", "sub", "accepted_at", "delegation_serial")]
        cases += [(self.receipt, "status", everything), (self.receipt, "approval_jti", {"records_bound", "gateway_approval"}),
                  (self.receipt, "decision_evidence_hash", {"decision_record", "records_bound"}),
                  (self.receipt, "decision_evidence_version", {"decision_record", "records_bound"})]
        cases += [(self.approval, name, {"records_bound", "gateway_approval"}) for name in ("jti", "intent_hash", "sub")]
        cases += [(self.approval, name, {"gateway_approval"}) for name in ("decision", "iat", "exp", "aud", "iss")]
        for change, name, questions in cases:
            for value in (None, "", True):
                with self.subTest(record=change.__name__, claim=name, value=value):
                    got, _ = self.ask(change(self.v3.bundle(), **{name: value}))
                    for q in questions:
                        self.assertEqual(got[q].verdict, UNDETERMINED, got[q])

    def test_wrong_keys_leave_every_dependent_question_open(self) -> None:
        b = self.v3.bundle()
        everything = set(QUESTIONS) - NEVER
        for signer, record, typ, questions in (
                (Signer("bank1"), "receipt", RECEIPT, everything),
                (Signer("gw1"), "approval_assertion", APPROVAL, {"records_bound", "gateway_approval"})):
            with self.subTest(record):
                got, _ = self.ask({**b, record: signer.sign(typ, payload(b[record]))})
                self.assertEqual({q for q in everything if got[q].verdict == UNDETERMINED}, questions)

    def test_malformed_and_empty_evidence(self) -> None:
        for b in ({}, None, {**self.w.bundle(), "receipt": 5}):
            got, kinds = self.ask(b)
            self.assertEqual(kinds, {"bundle_malformed"})
            self.assertEqual({a.verdict for a in got.values()}, {UNDETERMINED})
            self.assertEqual({a.reasons[0] for q, a in got.items() if q not in NEVER}, {"bundle_malformed"})
        for version in (1, 2, 3):  # nothing established
            self.assertEqual({a.verdict for a in verdicts.answers(verdicts.Facts(version=version))}, {UNDETERMINED})

    def test_malformed_amount_and_audit_times_return_answers(self) -> None:
        amount = self.w.bundle()
        amount["intent"]["amount"] = "not-money"
        got, kinds = self.ask(amount)
        self.assertEqual(kinds, {"bundle_malformed"})
        self.assertEqual({answer.verdict for answer in got.values()}, {UNDETERMINED})

        last = self.w.bundle()
        last["audit"]["entries"][-1]["at"] = "not-a-time"
        got, kinds = self.ask(last)
        self.assertIn("audit_chain_broken", kinds)
        self.assertIn("audit_segment_short", kinds)
        self.assertEqual(got["unrevoked_at_acceptance"].verdict, UNDETERMINED)

        earlier = self.log(lambda specs: specs.insert(3, {**specs[3], "t": self.w.now - 1}))
        earlier["audit"]["entries"][3]["at"] = "not-a-time"
        got, kinds = self.ask(earlier)
        self.assertIn("certificate_invalid", kinds)
        self.assertEqual(got["delegated_authority"].verdict, UNDETERMINED)

    def test_no_corrupted_member_stops_the_report(self) -> None:
        """Every member of the bundle, and every signed receipt and approval claim, replaced in turn."""
        base = self.w.bundle()

        def paths(value: object, path: tuple = ()) -> list[tuple]:
            children = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
            return [path, *(p for key, child in children for p in paths(child, (*path, key)))]

        for path in paths(base)[1:]:
            for bad in (None, "", "\ud800", [1], {"a": 1}):
                broken = json.loads(json.dumps(base))
                at = broken
                for key in path[:-1]:
                    at = at[key]
                at[path[-1]] = bad
                with self.subTest(path=path, bad=ascii(bad)):
                    self.ask(broken)
        for member, change in (("receipt", self.receipt), ("approval_assertion", self.approval)):
            for claim in payload(base[member]):
                for bad in ("", [1], {"a": 1}):
                    with self.subTest(member=member, claim=claim, bad=bad):
                        _, kinds = self.ask(change(self.w.bundle(), **{claim: bad}))
                        if claim == "sub":
                            self.assertIn("sub_mismatch", kinds)
        lone = self.w.bundle()
        lone["intent"]["payee_id"] = "\ud800"
        self.assertEqual(self.ask(lone)[1], {"bundle_malformed"})

    def test_version_1_is_answered_under_its_own_rules(self) -> None:
        from test_mandate_verify import World
        w = World()
        got = {a.question.id: a.verdict for a in w.run(w.bundle()).answers}
        self.assertEqual({q for q, v in got.items() if v == SETTLED}, set(QUESTIONS) - NEVER - {"decision_record"})
        early = w.chain(w.entry_specs()[:3])
        b = {**w.bundle(), "audit": {"entries": early, "checkpoint": w.checkpoint(early, at=w.now - 1)}}
        rep = w.run(b)
        self.assertEqual(rep.failures, [])
        self.assertEqual({a.question.id: a.verdict for a in rep.answers}["unrevoked_at_acceptance"], UNDETERMINED)

    # ---- two tree heads ----------------------------------------------------------------------------

    def test_retained_history_extends(self) -> None:
        w, inputs = self.w, [bytes([i]) * 32 for i in range(12)]
        def compare(old: str, new: str, first: int, second: int, proof: list[bytes]) -> tuple[str, list[str], set[str]]:
            rep = mv.consistency(old, new, {"first": first, "second": second, "proof": [mv.b64e(p) for p in proof]}, w.trust.keys())
            (a,) = rep.answers
            return a.verdict, a.reasons, rep.kinds()

        old, new, proof = w.sth(inputs[:7]), w.sth(inputs), naive.subproof(7, inputs, True)
        self.assertEqual(compare(old, new, 7, 12, proof), (SETTLED, ["consistency_proven"], set()))
        self.assertEqual(compare(old, new, 7, 12, proof[:-1]), (UNDETERMINED, ["consistency_not_proven"], {"consistency_invalid"}))
        forked = w.sth([*inputs[:6], b"x" * 32])
        self.assertEqual(compare(old, forked, 7, 7, []), (CONTRADICTED, ["two_roots_for_one_size"], {"consistency_invalid"}))
        fake = w.sth([*inputs[:6], b"x" * 32], signer=Signer("ta1"))
        self.assertEqual(compare(old, fake, 7, 7, []), (UNDETERMINED, ["tree_head_not_authenticated"], {"checkpoint_invalid"}))

    # ---- command line ------------------------------------------------------------------------------

    def cli(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = mv.main(list(args))
        return code, out.getvalue()

    def test_command_line(self) -> None:
        """The exit code follows the checks, not the answers, in both formats."""
        with tempfile.TemporaryDirectory() as directory:
            d = Path(directory)
            (d / "bundle.pem").write_text(self.w.trust_bundle, encoding="utf-8")
            keys = ["--trust-bundle", str(d / "bundle.pem")]
            for name, signer in (("gateway", self.w.gateway), ("bank", self.w.bank), ("trust", self.w.trust)):
                (d / f"{name}.json").write_text(json.dumps(signer.jwks()), encoding="utf-8")
                keys += [f"--{name}-jwks", str(d / f"{name}.json")]
            bad = self.w.bundle()
            bad["intent"]["amount"] = "1.00"
            cases = {"paid": (json.dumps(self.v3.bundle()), 0, SETTLED), "bad": (json.dumps(bad), 1, UNDETERMINED),
                     "rejected": (json.dumps(self.receipt(self.w.bundle(), status="rejected")), 0, CONTRADICTED),
                     "open": (json.dumps(self.receipt(self.w.bundle(), status="unresolved")), 0, UNDETERMINED),
                     "broken": ("{", 1, UNDETERMINED)}
            for name, (text, code, verdict) in cases.items():
                with self.subTest(name):
                    (d / "b.json").write_text(text, encoding="utf-8")
                    got, out = self.cli(str(d / "b.json"), *keys)
                    self.assertEqual(got, code, out)
                    paid = next(line for line in out.splitlines() if "[recorded_paid]" in line)
                    self.assertTrue(paid.startswith(verdicts.TEXT[verdict] + " "), paid)
                    self.assertIn("[bank_ledger_paid]", out)
                    self.assertIn("[user_understood]", out)
                    self.assertEqual("FAIL " in out, code == 1)
                    self.assertEqual("THE EVIDENCE FAILED VERIFICATION" in out, code == 1)
                    self.assertEqual("evidence bundle verifies" in out, code == 0)
                    got, out = self.cli(str(d / "b.json"), *keys, "--format", "json")
                    self.assertEqual(got, code)
                    doc = json.loads(out)
                    self.assertEqual((doc["report_version"], doc["verification"]["valid"], bool(doc["verification"]["failures"])),
                                     (1, code == 0, code == 1))
                    self.assertEqual({q["id"]: q["verdict"] for q in doc["questions"]}["recorded_paid"], verdict)
                    self.assertEqual([q["id"] for q in doc["questions"]], QUESTIONS)
                    self.assertTrue(all(q["claim"] and q["source"] and q["limits"] for q in doc["questions"]))
                    self.assertEqual(doc["payment_id"], None if name == "broken" else "pay_1")
            (d / "old").write_text("x", encoding="utf-8")
            got, out = self.cli("consistency", str(d / "old"), str(d / "old"), str(d / "none"), "--trust-jwks", str(d / "trust.json"),
                                "--format", "json")
            self.assertEqual((got, json.loads(out)["questions"][0]["verdict"]), (1, UNDETERMINED))


if __name__ == "__main__":
    unittest.main()
