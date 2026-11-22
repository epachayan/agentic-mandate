"""Differential test: every delegation verifier must give the same verdict on every case.

    python contracts/tools/delegation_diff.py            # golden vectors + deterministic mutations
    python contracts/tools/delegation_diff.py --golden   # golden vectors only

Cases are the golden vectors (contracts/testdata/delegation-vectors.json), where every verdict must
also equal the expected one, plus mutations of them (byte flips, truncations, entry changes, header
JSON variants) that have no expected verdict: there only agreement is checked. Implementations:
the Python reference (in process), Go (services/trust-go/cmd/delegation-diff) and C# (the bank test
runner's --delegation-verdicts mode). The verdict is the pair (reason, rule). Exit 1 on any
disagreement.
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import delegation_ref

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "contracts" / "testdata" / "delegation-vectors.json"
SEED = 20261120


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(d: bytes) -> str:
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def mutations(vectors: list[dict], per_vector: int) -> list[dict]:
    """Deterministic variants of the accepted vectors; no expected verdict."""
    rng = random.Random(SEED)
    out: list[dict] = []
    bases = [v for v in vectors if v["expected"] == "accept"]
    for v in bases:
        entries = json.loads(v["header"])
        ders = [b64d(e) for e in entries]

        def case(tag: str, header: str, v: dict = v) -> None:
            out.append({**v, "id": f"mut_{v['id']}_{tag}", "header": header, "expected": None, "expected_rule": None})

        for i in range(per_vector):
            k = rng.randrange(len(ders))
            d = bytearray(ders[k])
            pos = rng.randrange(len(d))
            d[pos] ^= 1 << rng.randrange(8)
            case(f"flip{i}_e{k}_b{pos}", json.dumps([b64e(bytes(d)) if j == k else e for j, e in enumerate(entries)]))
        for k, der in enumerate(ders):
            for cut in (1, 2, len(der) // 2, len(der) - 1):
                case(f"trunc_e{k}_{cut}", json.dumps([b64e(der[:cut]) if j == k else e for j, e in enumerate(entries)]))
            case(f"extra_e{k}", json.dumps([b64e(der + b"\x00") if j == k else e for j, e in enumerate(entries)]))
        case("reversed", json.dumps(entries[::-1]))
        case("leaf_twice", json.dumps([entries[0], *entries]))
        case("no_intermediate", json.dumps(entries[:-1]))
        case("padded_b64", json.dumps([e + "=" for e in entries]))
        case("std_b64", json.dumps([e.replace("-", "+").replace("_", "/") for e in entries]))
        case("escaped_json", "[" + ",".join('"\\u00' + format(ord(e[0]), "02x") + e[1:] + '"' for e in entries) + "]")
        case("spaced_json", " [ " + " , ".join(json.dumps(e) for e in entries) + " ] ")
        case("trailing_comma", "[" + ",".join(json.dumps(e) for e in entries) + ",]")
        case("nested", json.dumps([entries]))
        case("null_entry", json.dumps([*entries, None]))
        case("empty", "")
        case("bom", "﻿" + v["header"])
    return out


def run_go(path: Path) -> dict[str, tuple[str, str]]:
    p = subprocess.run(["go", "run", "./cmd/delegation-diff", str(path)], cwd=ROOT / "services" / "trust-go",
                       capture_output=True, text=True, check=True)
    return {d["id"]: (d["reason"], d["rule"]) for d in map(json.loads, p.stdout.splitlines())}


def run_cs(path: Path) -> dict[str, tuple[str, str]]:
    p = subprocess.run(["dotnet", "run", "--project", "tests/Mandate.Bank.Tests", "--", "--delegation-verdicts", str(path)],
                       cwd=ROOT / "services" / "bank-agent-cs", capture_output=True, text=True, check=True)
    lines = [ln for ln in p.stdout.splitlines() if ln.startswith("{")]
    return {d["id"]: (d["reason"], d["rule"]) for d in map(json.loads, lines)}


def run_py(data: dict) -> dict[str, tuple[str, str]]:
    out = {}
    for v in data["vectors"]:
        try:
            r = delegation_ref.verify(v["header"], v.get("trust_bundle_pem", data["trust_bundle_pem"]), v["now"], v["revocation"], v["peer_spiffe_id"],
                                      v["token_sub"], v["request"], max_staleness=v["max_staleness_seconds"])
            out[v["id"]] = (r.reason, r.rule)
        except Exception as e:
            out[v["id"]] = (f"exception:{type(e).__name__}", "")
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--golden", action="store_true", help="golden vectors only")
    ap.add_argument("--per-vector", type=int, default=40, help="random byte flips per accepted vector")
    args = ap.parse_args()
    golden = json.loads(VECTORS.read_text(encoding="utf-8"))
    cases = list(golden["vectors"]) + ([] if args.golden else mutations(golden["vectors"], args.per_vector))
    data = {"trust_bundle_pem": golden["trust_bundle_pem"], "vectors": cases}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "cases.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        verdicts = {"python": run_py(data), "go": run_go(path), "c#": run_cs(path)}
    bad = []
    for v in cases:
        got = {impl: verdicts[impl].get(v["id"], ("missing", "")) for impl in verdicts}
        want = None if v.get("expected") is None else (v["expected"], v["expected_rule"] if v["expected"] != "accept" else "")
        if len(set(got.values())) != 1 or (want is not None and got["python"] != want):
            bad.append((v["id"], want, got))
    for vid, want, got in bad:
        print(f"DISAGREE {vid}: expected {want} " + " ".join(f"{k}={r}/{u}" for k, (r, u) in got.items()))
    golden_n = len(golden["vectors"])
    print(f"{'FAIL' if bad else 'ok  '} {len(cases)} cases ({golden_n} golden, {len(cases) - golden_n} mutations), "
          f"{len(bad)} disagreement(s) across python, go, c#")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
