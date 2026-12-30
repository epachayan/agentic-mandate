"""Release artifact and canonical input invariants for D36."""

from __future__ import annotations

import gzip
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

from build_policy_bundle import ROOT, release, stored_gzip, validate_archive
from decision_canonical import MAX_INTEGER, canonical, digest, digest_bytes, loads


class CanonicalTest(unittest.TestCase):
    def test_shared_vectors(self) -> None:
        """The bank runs the same file (Decision_input_canonical_bytes_are_the_sent_bytes)."""
        vectors = loads((ROOT / "contracts/testdata/decision-canonical-vectors.json").read_bytes())
        for vector in vectors["valid"]:
            with self.subTest(vector["name"]):
                body = canonical(loads(vector["json"]))
                self.assertEqual(body.decode("utf-8"), vector["canonical"])
                self.assertEqual(digest_bytes(body), vector["sha256"])
        for vector in vectors["invalid"]:
            with self.subTest(vector["name"]), self.assertRaises(ValueError):
                canonical(loads(vector["json"]))

    def test_nested_utf16_order_and_escapes(self) -> None:
        self.assertEqual(canonical({"\ue000": [True, None], "\U00010000": {"b": 2, "a": "\n"}}),
                         ('{"' + chr(0x10000) + '":{"a":"\\n","b":2},"' + chr(0xE000) + '":[true,null]}').encode())

    def test_rejects_nonprofile_values(self) -> None:
        for value in (1.0, MAX_INTEGER + 1, -MAX_INTEGER - 1, "\ud800", {"x": float("nan")}):
            with self.subTest(value=repr(value)), self.assertRaises((ValueError, UnicodeError)):
                canonical(value)
        for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                loads(raw)


class BundleTest(unittest.TestCase):
    def test_release_is_deterministic_and_checked(self) -> None:
        a, b = release(), release()
        self.assertEqual(a, b)
        inventory = loads(a["inventory.json"])
        policy_hash = digest(inventory)
        self.assertIn(policy_hash.encode(), a["bank.env"])
        validate_archive(a["mandate"], inventory, policy_hash)

    def test_archive_bytes_do_not_depend_on_the_compressor(self) -> None:
        archive = release()["mandate"]
        self.assertEqual(archive[10] & 0b110, 0, "the first deflate block is stored, not compressed")
        for size in (0, 1, 65535, 65536, 200_000):
            with self.subTest(size=size):
                body = bytes(i % 251 for i in range(size))
                self.assertEqual(gzip.decompress(stored_gzip(body)) if size else b"", body)

    def test_policy_inventory_covers_code_and_data(self) -> None:
        for name in ("extra.rego", "data/extra.json", "data/more/limits.yaml"):
            with self.subTest(name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "policy/data/more").mkdir(parents=True)
                for source in ("policy/payments.rego", "policy/payments_test.rego", "policy/data/mandate_config.json"):
                    (root / source).write_bytes((ROOT / source).read_bytes())
                before = release(root)
                self.assertEqual(before, release())
                (root / "policy" / name).write_text("package extra\n", encoding="ascii")
                with self.assertRaisesRegex(ValueError, name):
                    release(root)
                (root / "policy" / name).unlink()
                config = root / "policy/data/mandate_config.json"
                config.write_bytes(config.read_bytes() + b"\n")
                self.assertNotEqual(before["bank.env"], release(root)["bank.env"], "data changes the policy hash too")

    def test_changed_source_changes_revision(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "policy/data").mkdir(parents=True)
            (root / "policy/payments.rego").write_bytes((ROOT / "policy/payments.rego").read_bytes())
            (root / "policy/data/mandate_config.json").write_bytes((ROOT / "policy/data/mandate_config.json").read_bytes())
            first = release(root)
            (root / "policy/payments.rego").write_bytes((root / "policy/payments.rego").read_bytes() + b"\n")
            second = release(root)
            self.assertNotEqual(first["bank.env"], second["bank.env"])
            self.assertNotEqual(first["mandate"], second["mandate"])

    def test_archive_mutations_are_rejected(self) -> None:
        built = release()
        inventory = loads(built["inventory.json"])
        policy_hash = digest(inventory)
        with tarfile.open(fileobj=io.BytesIO(built["mandate"]), mode="r:gz") as archive:
            files = {item.name: archive.extractfile(item).read() for item in archive}

        def repack(values: dict[str, bytes]) -> bytes:
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w:gz") as archive:
                for name, body in values.items():
                    item = tarfile.TarInfo(name)
                    item.size = len(body)
                    archive.addfile(item, io.BytesIO(body))
            return out.getvalue()

        for changed in ({**files, "data.json": files["data.json"] + b" "},
                        {**files, "extra.rego": b"package extra"},
                        {**files, ".manifest": json.dumps({"revision": "wrong", "roots": [""], "rego_version": 1}).encode()}):
            with self.subTest(changed=set(changed) - set(files)), self.assertRaises(ValueError):
                validate_archive(repack(changed), inventory, policy_hash)


if __name__ == "__main__":
    unittest.main()
