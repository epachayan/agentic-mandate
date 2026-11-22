"""Tests for the Merkle checks of mandate-verify (ADR D26): RFC 9162 verifiers against the
independent vectors, evidence bundles version 2, and the consistency command.

Trees are built with contracts/tools/gen_merkle_vectors.py (the naive RFC 6962 definitions), not
with the code under test.

    python -m unittest discover -s tools/mandate-verify -v
"""

from __future__ import annotations

import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "contracts" / "tools"))
from test_mandate_verify import VECTORS, Signer, World, at_text

import gen_merkle_vectors as naive
import mandate_verify as mv

MERKLE = VECTORS.parent / "merkle-vectors.json"
GENERATED = VECTORS.parent / "generated"


def b64(b: bytes) -> str:
    return mv.b64e(b)


class MerkleVerifierTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.v = json.loads(MERKLE.read_text(encoding="utf-8"))
        cls.inputs = [bytes.fromhex(x) for x in cls.v["leaf_inputs"]]

    def root(self, n: int) -> bytes:
        return naive.mth(self.inputs[:n])

    def test_vectors_regenerate(self):
        self.assertEqual(MERKLE.read_text(encoding="utf-8"), json.dumps(naive.build(), indent=1, sort_keys=True) + "\n")

    def test_inclusion_vectors(self):
        for c in self.v["inclusion"]:
            i, n, path = c["index"], c["size"], [bytes.fromhex(p) for p in c["path"]]
            leaf, root = mv.leaf_hash(self.inputs[i]), self.root(n)
            self.assertTrue(mv.verify_inclusion(i, n, leaf, path, root), f"{i}/{n}")
            for k in range(len(path)):
                bad = list(path)
                bad[k] = bytes([bad[k][0] ^ 1]) + bad[k][1:]
                self.assertFalse(mv.verify_inclusion(i, n, leaf, bad, root), f"tampered {k} of {i}/{n}")
            self.assertFalse(mv.verify_inclusion(i, n, mv.leaf_hash(self.inputs[i + 1]), path, root))

    def test_consistency_vectors(self):
        for c in self.v["consistency"]:
            m, n, proof = c["first"], c["second"], [bytes.fromhex(p) for p in c["proof"]]
            r1, r2 = self.root(m), self.root(n)
            self.assertTrue(mv.verify_consistency(m, n, r1, r2, proof), f"{m}->{n}")
            for k in range(len(proof)):
                bad = list(proof)
                bad[k] = bytes([bad[k][0] ^ 1]) + bad[k][1:]
                self.assertFalse(mv.verify_consistency(m, n, r1, r2, bad), f"tampered {k} of {m}->{n}")

    def test_misfit_proofs(self):
        """Each structural check, with hashes that line up but a shape that does not fit the sizes."""
        d, junk = self.inputs, mv.leaf_hash(b"junk")
        l0, l2 = mv.leaf_hash(d[0]), mv.leaf_hash(d[2])
        r = self.root
        self.assertFalse(mv.verify_inclusion(0, 3, l0, naive.path(0, d[:2]), r(2)))
        self.assertFalse(mv.verify_inclusion(0, 2, l0, [*naive.path(0, d[:2]), junk], mv.node_hash(junk, r(2))))
        self.assertFalse(mv.verify_inclusion(2, 2, l2, [junk], mv.node_hash(l2, junk)))
        self.assertFalse(mv.verify_consistency(3, 5, r(3), r(4), naive.subproof(3, d[:4], True)))
        self.assertFalse(mv.verify_consistency(1, 2, r(1), r(2), []))
        self.assertFalse(mv.verify_consistency(3, 4, r(3), r(4), []))
        self.assertFalse(mv.verify_consistency(3, 2, r(3), mv.node_hash(r(3), junk), [r(3), junk]))
        self.assertFalse(mv.verify_consistency(5, 5, r(5), r(5), [junk]))
        self.assertFalse(mv.verify_consistency(3, 4, r(3), r(4), [*naive.subproof(3, d[:4], True), junk]))
        # trailing data with both roots built to absorb it (only the mid-loop size check refuses it)
        self.assertFalse(mv.verify_consistency(3, 4, mv.node_hash(junk, r(3)), mv.node_hash(junk, r(4)),
                                               [*naive.subproof(3, d[:4], True), junk]))

    def test_rewritten_history_fails(self):
        honest = self.inputs[:40]
        old = naive.mth(honest[:21])
        for k in (0, 7, 20):
            forged = list(honest)
            forged[k] = bytes([forged[k][0] ^ 0x80]) + forged[k][1:]
            self.assertFalse(mv.verify_consistency(21, 40, old, naive.mth(forged), naive.subproof(21, forged, True)), f"rewrite of {k}")
        self.assertTrue(mv.verify_consistency(21, 40, old, naive.mth(honest), naive.subproof(21, honest, True)))


class World2(World):
    """The World payment as an evidence bundle version 2, inside a log of 50 entries."""

    SIZE = 50
    FIRST = 41

    def tree(self, entries: list[dict]) -> list[bytes]:
        inputs = [mv.hashlib.sha256(f"other-entry/{i}".encode()).digest() for i in range(self.SIZE)]
        for e in entries:
            inputs[e["seq"] - 1] = mv.b64d(e["entry_hash"])
        return inputs

    def sth(self, inputs: list[bytes], signer: Signer | None = None, **over) -> str:
        p = {"iss": mv.TRUST_ISS, "head_hash": b64(inputs[-1]), "count": len(inputs), "tree_size": len(inputs),
             "root_hash": b64(naive.mth(inputs)), "at": self.now + 700, **over}
        return (signer or self.trust).sign("mandate-checkpoint+jwt", p)

    def audit(self, entries: list[dict], size: int | None = None) -> dict:
        inputs = self.tree(entries)[:size or self.SIZE]
        last = entries[-1]["seq"] - 1
        return {"entries": entries, "checkpoint": self.sth(inputs),
                "inclusion": {"leaf_index": last, "tree_size": len(inputs), "path": [b64(p) for p in naive.path(last, inputs)]}}

    def bundle(self) -> dict:
        b = super().bundle()
        b["version"] = 2
        b["audit"] = self.audit(self.chain(self.entry_specs(), self.FIRST))
        return b


class EvidenceV2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.w = World2()

    def kinds(self, b: dict) -> set[str]:
        return self.w.run(b).kinds()

    def test_valid_v2_bundle_verifies(self):
        rep = self.w.run(self.w.bundle())
        self.assertEqual(rep.failures, [])
        self.assertTrue(any("included in the signed tree head" in p for p in rep.passed))

    def test_inclusion_invalid(self):
        for mutate in (lambda a: a["inclusion"]["path"].__setitem__(0, b64(b"\x00" * 32)),
                       lambda a: a["inclusion"].update(leaf_index=a["inclusion"]["leaf_index"] - 1),
                       lambda a: a["inclusion"].update(tree_size=a["inclusion"]["tree_size"] - 1),
                       lambda a: a["inclusion"]["path"].pop(),
                       lambda a: a["inclusion"]["path"].__setitem__(0, "not base64!")):
            b = self.w.bundle()
            mutate(b["audit"])
            self.assertEqual(self.kinds(b), {"inclusion_invalid"})

    def test_inclusion_of_the_entry_at_another_position(self):
        """A valid audit path for the last entry's hash, but at a leaf other than seq - 1."""
        b = self.w.bundle()
        entries = b["audit"]["entries"]
        inputs = self.w.tree(entries)
        inputs[47] = mv.b64d(entries[-1]["entry_hash"])
        b["audit"]["checkpoint"] = self.w.sth(inputs)
        b["audit"]["inclusion"] = {"leaf_index": 47, "tree_size": len(inputs), "path": [b64(p) for p in naive.path(47, inputs)]}
        self.assertEqual(self.kinds(b), {"inclusion_invalid"})

    def test_checkpoint_invalid(self):
        entries = self.w.chain(self.w.entry_specs(), self.w.FIRST)
        inputs = self.w.tree(entries)
        for cp in (self.w.sth(inputs, signer=Signer("ta1")), self.w.sth(inputs, tree_size=49), self.w.sth(inputs, root_hash=None),
                   self.w.checkpoint(entries)):  # a version 1 checkpoint has no tree head
            b = self.w.bundle()
            b["audit"]["checkpoint"] = cp
            self.assertEqual(self.kinds(b), {"checkpoint_invalid"})

    def test_a_tampered_entry_breaks_the_chain_not_only_the_leaf(self):
        b = self.w.bundle()
        b["audit"]["entries"][1]["detail"]["type"] = "accept"
        self.assertIn("audit_chain_broken", self.kinds(b))

    def test_audit_segment_short(self):
        """Cutting the segment before accepted_at + margin could hide a revocation."""
        specs = self.w.entry_specs()[:-1]  # drop the entry after acceptance; the last is now at now - 60
        entries = self.w.chain(specs, self.w.FIRST)
        b = self.w.bundle()
        b["audit"] = self.w.audit(entries)
        self.assertEqual(self.kinds(b), {"audit_segment_short"})
        # the same segment is complete when it ends at the head of the log
        b["audit"] = self.w.audit(entries, size=entries[-1]["seq"])
        self.assertEqual(self.kinds(b), set())

    def test_hidden_revocation_is_found(self):
        """A revocation before acceptance inside a complete segment invalidates the delegation."""
        specs = self.w.entry_specs()
        c = self.w.claims
        specs.insert(3, {**specs[0], "action": "revoke", "outcome": "ok", "serial": "", "t": self.w.now - 10,
                         "detail": {"by": "run_id", "value": c["run_id"], "reason": "kill"}})
        b = self.w.bundle()
        b["audit"] = self.w.audit(self.w.chain(specs, self.w.FIRST))
        self.assertEqual(self.kinds(b), {"certificate_invalid"})

    def test_v1_still_verifies(self):
        w = World()
        self.assertEqual(w.run(w.bundle()).failures, [])

    def test_go_issued_v2_proof(self):
        """Interop: a version 2 proof the Go trust authority served (written by its tests)."""
        path = GENERATED / "trust-audit-proof-v2.json"
        if not path.exists():
            self.skipTest("run the trust-go tests first (make trust)")
        sample = json.loads(path.read_text(encoding="utf-8"))
        keys = mv.load_jwks_obj(sample["trust_jwks"])
        p = sample["proof"]
        cp = mv.tree_head(p["checkpoint"], keys, mv.TRUST_ISS)
        last = p["entries"][-1]
        self.assertEqual(p["inclusion"]["leaf_index"], last["seq"] - 1)
        self.assertTrue(mv.verify_inclusion(p["inclusion"]["leaf_index"], cp["tree_size"], mv.leaf_hash(mv.b64d(last["entry_hash"])),
                                            [mv.b64d(x) for x in p["inclusion"]["path"]], mv.b64d(cp["root_hash"])))


class ConsistencyCommandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.w = World2()
        cls.inputs = cls.w.tree([])

    def heads(self, m: int, n: int, inputs: list[bytes] | None = None) -> tuple[str, str, dict]:
        d = inputs or self.inputs
        old = self.w.sth(self.inputs[:m])
        new = self.w.sth(d[:n])
        return old, new, {"first": m, "second": n, "proof": [b64(p) for p in naive.subproof(m, d[:n], True)]}

    def keys(self) -> dict:
        return self.w.trust.keys()

    def test_consistent_heads(self):
        for m, n in ((1, 50), (21, 40), (32, 50), (50, 50)):
            old, new, proof = self.heads(m, n)
            self.assertEqual(mv.consistency(old, new, proof, self.keys()).failures, [], f"{m}->{n}")

    def test_rewritten_log_is_inconsistent(self):
        forged = list(self.inputs)
        forged[3] = bytes(32)
        old, new, proof = self.heads(21, 40, forged)
        self.assertEqual(mv.consistency(old, new, proof, self.keys()).kinds(), {"consistency_invalid"})

    def test_wrong_sizes_or_signer(self):
        old, new, proof = self.heads(21, 40)
        self.assertEqual(mv.consistency(old, new, {**proof, "first": 20}, self.keys()).kinds(), {"consistency_invalid"})
        self.assertEqual(mv.consistency(new, old, proof, self.keys()).kinds(), {"consistency_invalid"})
        self.assertEqual(mv.consistency(old, new, {**proof, "proof": ["!"]}, self.keys()).kinds(), {"consistency_invalid"})
        self.assertEqual(mv.consistency(old, new, [], self.keys()).kinds(), {"consistency_invalid"})
        other = Signer("ta1").sign("mandate-checkpoint+jwt", {"iss": mv.TRUST_ISS, "count": 40, "tree_size": 40, "root_hash": "AA", "head_hash": "AA"})
        self.assertEqual(mv.consistency(old, other, proof, self.keys()).kinds(), {"checkpoint_invalid"})

    def test_go_served_consistency(self):
        """Interop: two signed tree heads and the proof between them, from the Go trust authority."""
        path = GENERATED / "trust-audit-consistency.json"
        if not path.exists():
            self.skipTest("run the trust-go tests first (make trust)")
        s = json.loads(path.read_text(encoding="utf-8"))
        rep = mv.consistency(s["old"], s["new"], s["proof"], mv.load_jwks_obj(s["trust_jwks"]))
        self.assertEqual(rep.failures, [])

    def test_cli(self):
        old, new, proof = self.heads(21, 40)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "old.jws").write_text(old, encoding="utf-8")
            (p / "new.jws").write_text(new + "\n", encoding="utf-8")
            (p / "proof.json").write_text(json.dumps(proof), encoding="utf-8")
            bad = copy.deepcopy(proof)
            bad["proof"][0] = b64(bytes(32))
            (p / "bad.json").write_text(json.dumps(bad), encoding="utf-8")
            (p / "trust.json").write_text(json.dumps(self.w.trust.jwks()), encoding="utf-8")
            args = ["--trust-jwks", str(p / "trust.json")]
            with open(os.devnull, "w") as null:
                out, sys.stdout = sys.stdout, null
                try:
                    self.assertEqual(mv.main(["consistency", str(p / "old.jws"), str(p / "new.jws"), str(p / "proof.json"), *args]), 0)
                    self.assertEqual(mv.main(["consistency", str(p / "old.jws"), str(p / "new.jws"), str(p / "bad.json"), *args]), 1)
                finally:
                    sys.stdout = out


_ = at_text  # shared helper, imported for symmetry with test_mandate_verify

if __name__ == "__main__":
    unittest.main()
