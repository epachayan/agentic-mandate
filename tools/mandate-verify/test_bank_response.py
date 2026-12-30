"""Evidence bundle version 4: the external bank's own signed answer (ADR D40).

    python -m unittest discover -s tools/mandate-verify -v
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "contracts" / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bank_response as br
import test_decision_v3
from verdicts import CONTRADICTED, SETTLED, UNDETERMINED

import mandate_verify as mv

ISSUER = "0015800001041RHAAY"
ASK = "bank_confirmed_paid"


class ExternalBank:
    """Signs responses as an Open Banking ASPSP does."""

    def __init__(self, kid: str = "aspsp-1") -> None:
        self.kid = kid
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def jwks(self) -> dict:
        n = self.key.public_key().public_numbers()
        return {"keys": [{"kty": "RSA", "use": "sig", "kid": self.kid, "n": mv.b64e(n.n.to_bytes(256, "big")), "e": mv.b64e(n.e.to_bytes(3, "big"))}]}

    def sign(self, body: str, **head: Any) -> dict[str, str]:
        header = {"alg": "PS256", "kid": self.kid, br.PREFIX + "iat": 1762500100, br.PREFIX + "iss": ISSUER, br.PREFIX + "tan": "openbanking.org.uk",
                  "crit": [br.PREFIX + n for n in ("iat", "iss", "tan")], **head}
        h = mv.b64e(json.dumps({k: v for k, v in header.items() if v is not None}).encode())
        s = self.key.sign(f"{h}.{mv.b64e(body.encode('utf-8'))}".encode(), padding.PSS(padding.MGF1(hashes.SHA256()), 32), hashes.SHA256())
        return {"body": body, "signature": f"{h}..{mv.b64e(s)}"}


class World4:
    """The version 3 test payment, with the external bank's answer."""

    ACCOUNT = "HDFC0000001:50100012341234"

    def __init__(self) -> None:
        self.v3 = test_decision_v3.EvidenceV3Test("test_valid_and_legacy")
        self.v3.setUp()
        self.w, self.aspsp = self.v3.world, ExternalBank()

    def data(self) -> dict[str, Any]:
        i = self.w.intent
        return {"DomesticVRPId": "b-1", "ConsentId": i["mandate_id"], "Status": "AcceptedSettlementCompleted", "StatusUpdateDateTime": "2026-11-07T10:01:00Z",
                "Instruction": {"EndToEndIdentification": "e2e-1", "InstructedAmount": {"Amount": i["amount"], "Currency": i["currency"]},
                                "CreditorAccount": {"SchemeName": "IN.IFSC.ACCOUNT", "Identification": self.ACCOUNT}}}

    def bundle(self, data: dict | None = None, **head: Any) -> dict:
        b = self.v3.bundle()
        b["version"] = 4
        b["approval_assertion"] = self.w.assertion(display={"payee_name": "BESCOM", "masked_account": "XXXXXXXX1234"})
        b["bank_response"] = self.aspsp.sign(json.dumps({"Data": data or self.data()}), **head)
        return b

    def run(self, b: dict, **over: Any) -> mv.Report:
        w = self.w
        args = {"aspsp_keys": br.load_keys(self.aspsp.jwks()), "aspsp_iss": ISSUER, **over}
        return mv.verify(b, w.trust_bundle, w.gateway.keys(), w.bank.keys(), w.trust.keys(), **args)

    def receipt(self, b: dict, **over: Any) -> dict:
        claims = {**json.loads(mv.b64d(b["receipt"].split(".")[1])), **over}
        return {**b, "receipt": self.w.bank.sign("mandate-receipt+jwt", {k: v for k, v in claims.items() if v is not None})}


class BankResponseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.w = World4()

    def expect(self, b: dict, verdict: str, reason: str, failures: set[str], **run: Any) -> mv.Report:
        rep = self.w.run(b, **run)
        a = {a.question.id: a for a in rep.answers}[ASK]
        self.assertEqual((a.verdict, rep.kinds()), (verdict, failures), (a.reasons, rep.failures))
        self.assertIn(reason, a.reasons)
        return rep

    def test_the_banks_own_answer_settles_it(self) -> None:
        rep = self.expect(self.w.bundle(), SETTLED, "bank_completed_payment", set())
        answers = {a.question.id: a for a in rep.answers}
        self.assertEqual({q for q, a in answers.items() if a.verdict != SETTLED}, {"bank_ledger_paid", "user_understood"})
        self.assertEqual(answers[ASK].details["bank_signed_at"], 1762500100)
        data = self.w.data()
        data["Status"] = "Rejected"
        self.expect(self.w.receipt(self.w.bundle(data), status="rejected"), CONTRADICTED, "bank_rejected_payment", set())
        data = self.w.data()
        whole, _, cents = data["Instruction"]["InstructedAmount"]["Amount"].partition(".")
        data["Instruction"]["InstructedAmount"]["Amount"] = f"{whole}.{cents}000"
        self.expect(self.w.bundle(data), SETTLED, "bank_completed_payment", set())  # the same amount, written differently

    def test_the_receipt_cannot_say_something_else(self) -> None:
        for status in ("failed", "rejected", "unresolved"):
            with self.subTest(status):
                self.expect(self.w.receipt(self.w.bundle(), status=status), SETTLED, "bank_completed_payment", {"bank_response_mismatch"})
        data = self.w.data()
        data["Status"] = "Rejected"
        self.expect(self.w.bundle(data), CONTRADICTED, "bank_rejected_payment", {"bank_response_mismatch"})

    def test_bad_signatures(self) -> None:
        other = ExternalBank()
        good = self.w.bundle()
        body = good["bank_response"]["body"]
        invalid: dict[str, dict] = {
            "another key": other.sign(body), "another body": {**good["bank_response"], "body": body + " "},
            "attached": {"body": body, "signature": good["bank_response"]["signature"].replace("..", ".e30.")},
            "empty": {"body": body, "signature": ""}, "body": self.w.aspsp.sign("[]"), "not json": self.w.aspsp.sign("{"),
            "duplicate member": self.w.aspsp.sign('{"Data": {}, ' + body[1:])}
        for name, head in (("alg", {"alg": "RS256"}), ("kid", {"kid": "x"}), ("no kid", {"kid": None}), ("iss", {br.PREFIX + "iss": "other"}),
                           ("tan", {br.PREFIX + "tan": "other"}), ("iat", {br.PREFIX + "iat": "now"}), ("crit", {"crit": ["b64"]}),
                           ("no crit", {"crit": None}), ("crit type", {"crit": [1, "a"]})):
            invalid[name] = self.w.aspsp.sign(body, **head)
        for name, response in invalid.items():
            with self.subTest(name):
                self.expect({**good, "bank_response": response}, UNDETERMINED, "bank_response_invalid", {"bank_response_invalid"})
        for status in ("Pending", "AcceptedSettlementInProcess", None, ["x"]):
            data = {**self.w.data(), "Status": status}
            self.expect(self.w.bundle(data), UNDETERMINED, "bank_response_invalid", {"bank_response_invalid"})

    def test_an_answer_about_another_payment(self) -> None:
        def change(*path: str, value: object) -> dict:
            data = at = self.w.data()
            for step in path[:-1]:
                at = at[step]
            at[path[-1]] = value
            return data

        for path in (("DomesticVRPId",), ("ConsentId",), ("Instruction", "EndToEndIdentification"), ("Instruction", "InstructedAmount", "Amount"),
                     ("Instruction", "InstructedAmount", "Currency"), ("Instruction", "CreditorAccount", "Identification"), ("Instruction",)):
            for value in ("1.00", "", None, 5, {"a": 1}):
                with self.subTest(path=path, value=value):
                    rep = self.expect(self.w.bundle(change(*path, value=value)), UNDETERMINED, "bank_response_unbound", {"bank_response_mismatch"})
                    self.assertIn("CreditorAccount" if path == ("Instruction",) or "CreditorAccount" in path else
                                  path[-1], rep.failures[0][1])
        unnamed = self.w.receipt(self.w.bundle({**self.w.data(), "DomesticVRPId": None}), bank_payment_id=None)
        self.expect(unnamed, UNDETERMINED, "bank_response_unbound", {"bank_response_mismatch"})

    def test_without_the_banks_keys_nothing_is_claimed(self) -> None:
        rep = self.expect(self.w.bundle(), UNDETERMINED, "bank_response_unchecked", set(), aspsp_keys=None)
        self.assertTrue(any("was not checked" in n for n in rep.notes))
        self.expect(self.w.bundle(), UNDETERMINED, "bank_response_unchecked", set(), aspsp_iss=None)
        self.expect(self.w.receipt(self.w.bundle(), intent_hash="A" * 43), UNDETERMINED, "receipt_intent_hash_differs",
                    {"intent_mismatch", "decision_evidence_mismatch"})
        forged = {**self.w.bundle(), "receipt": "x.y.z"}
        self.expect(forged, UNDETERMINED, "bank_response_unbound", {"receipt_invalid", "decision_evidence_missing"})

    def test_versions(self) -> None:
        b = self.w.bundle()
        answer = b.pop("bank_response")
        self.expect(b, UNDETERMINED, "bundle_malformed", {"bundle_malformed"})
        self.expect({**b, "version": 3, "bank_response": answer}, UNDETERMINED, "bundle_malformed", {"bundle_malformed"})
        self.expect({**b, "version": 3}, UNDETERMINED, "bank_response_missing", set())
        for bad in (None, "x", {}, {"body": "x"}, {**answer, "body": 5}, {**answer, "more": "x"}, {**answer, "body": "\ud800"}):
            self.expect({**b, "bank_response": bad}, UNDETERMINED, "bundle_malformed", {"bundle_malformed"})
        without_record = {**b, "bank_response": answer}
        del without_record["decision_evidence"]
        self.assertIn("decision_evidence_missing", self.w.run(without_record).kinds())

    def test_the_mask_is_the_one_the_prompt_shows(self) -> None:
        self.assertEqual([br._masked(a) for a in ("", "1234", "12345", self.w.ACCOUNT, None)], ["", "XXXX", "X2345", "XXXXXXXX1234", None])

    def test_no_corrupted_member_stops_the_report(self) -> None:
        def paths(value: object, path: tuple = ()) -> list[tuple]:
            children = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
            return [path, *(p for key, child in children for p in paths(child, (*path, key)))]

        for path in paths(self.w.data())[1:]:
            for bad in (None, "", "\ud800", [1], {"a": 1}):
                at = data = self.w.data()
                for key in path[:-1]:
                    at = at[key]
                at[path[-1]] = bad
                with self.subTest(path=path, bad=ascii(bad)):
                    self.assertEqual(len(self.w.run(self.w.bundle(data)).answers), 10)

    def test_keys(self) -> None:
        small = ExternalBank().jwks()
        small["keys"][0]["n"] = mv.b64e(rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key().public_numbers().n.to_bytes(128, "big"))
        for doc in ({}, {"keys": []}, small, {"keys": [{**self.w.aspsp.jwks()["keys"][0], "use": "enc"}]}):
            with self.assertRaises(ValueError):
                br.load_keys(doc)

    def test_command_line(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            d, w = Path(directory), self.w.w
            files = {"b.json": self.w.bundle(), "gw": w.gateway.jwks(), "bank": w.bank.jwks(), "trust": w.trust.jwks(), "aspsp": self.w.aspsp.jwks()}
            for name, doc in files.items():
                (d / name).write_text(json.dumps(doc), encoding="utf-8")
            (d / "pem").write_text(w.trust_bundle, encoding="utf-8")
            args = [str(d / "b.json"), "--trust-bundle", str(d / "pem"), "--gateway-jwks", str(d / "gw"), "--bank-jwks", str(d / "bank"),
                    "--trust-jwks", str(d / "trust"), "--format", "json"]
            for extra, verdict in (([], UNDETERMINED), (["--aspsp-jwks", str(d / "aspsp"), "--aspsp-iss", ISSUER], SETTLED)):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(mv.main(args + extra), 0)
                self.assertEqual({q["id"]: q["verdict"] for q in json.loads(out.getvalue())["questions"]}[ASK], verdict)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                mv.main([*args, "--aspsp-jwks", str(d / "aspsp")])


if __name__ == "__main__":
    unittest.main()
