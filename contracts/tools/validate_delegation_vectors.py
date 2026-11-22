"""Check contracts/testdata/delegation-vectors.json against the reference verifier.

    python contracts/tools/validate_delegation_vectors.py              # every vector must match
    python contracts/tools/validate_delegation_vectors.py --mutate R4  # R4 disabled: must FAIL
    python contracts/tools/validate_delegation_vectors.py --mutations  # table: rule -> catching vectors

Also checks that regenerating the vectors gives byte-identical output, so the file cannot drift
from its documented construction.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import delegation_ref

VECTORS = Path(__file__).resolve().parents[1] / "testdata" / "delegation-vectors.json"
RULE_IDS = [rid for rid, _ in delegation_ref.RULES]


def run_one(v: dict, bundle: str, disabled: frozenset[str]) -> str:
    try:
        r = delegation_ref.verify(v["header"], v.get("trust_bundle_pem", bundle), v["now"], v["revocation"],
                                  v["peer_spiffe_id"], v["token_sub"], v["request"],
                                  max_staleness=v["max_staleness_seconds"], disabled=disabled)
    except Exception as e:  # a disabled rule can let later rules meet input they never expect
        return f"error:{type(e).__name__}"
    return r.reason


def check(data: dict, disabled: frozenset[str]) -> list[tuple[str, str, str]]:
    bad = []
    for v in data["vectors"]:
        got = run_one(v, data["trust_bundle_pem"], disabled)
        if got != v["expected"]:
            bad.append((v["id"], v["expected"], got))
    return bad


def coverage(data: dict) -> list[str]:
    """Every rule must be the expected rule of at least one vector."""
    have = {v["expected_rule"] for v in data["vectors"]}
    return [r for r in RULE_IDS if r not in have]


def regenerates_identically() -> bool:
    import gen_delegation_vectors
    fresh = json.dumps(gen_delegation_vectors.build(), indent=2, ensure_ascii=True) + "\n"
    return fresh == VECTORS.read_text(encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mutate", action="append", default=[], help="disable a rule (expect failures)")
    ap.add_argument("--mutations", action="store_true", help="print the mutation table")
    args = ap.parse_args()
    data = json.loads(VECTORS.read_text(encoding="utf-8"))

    if args.mutations:
        print("| Rule disabled | Vectors that fail | Example |")
        print("|---|---|---|")
        uncaught = []
        for rid in RULE_IDS:
            bad = check(data, frozenset({rid}))
            if not bad:
                uncaught.append(rid)
            print(f"| {rid} | {len(bad)} | {bad[0][0] + ' (' + bad[0][1] + ' -> ' + bad[0][2] + ')' if bad else 'NONE'} |")
        if uncaught:
            print(f"FAIL: no vector catches {', '.join(uncaught)}")
            return 1
        print("ok: every rule is caught by at least one vector")
        return 0

    disabled = frozenset(args.mutate)
    bad = check(data, disabled)
    for vid, want, got in bad:
        print(f"FAIL {vid}: expected {want}, got {got}")
    if disabled:
        print(f"{len(bad)} vector(s) fail with {', '.join(sorted(disabled))} disabled")
        return 1 if bad else 0
    missing = coverage(data)
    if missing:
        print(f"FAIL: no vector expects a rejection by {', '.join(missing)}")
        return 1
    if not regenerates_identically():
        print("FAIL: regenerating the vectors does not reproduce the committed file")
        return 1
    if bad:
        return 1
    slow = hostile_sizes(data)
    for msg in slow:
        print("FAIL " + msg)
    if slow:
        return 1
    print(f"ok   {len(data['vectors'])} delegation vectors match the reference verifier; regeneration is byte-identical; "
          "hostile sizes rejected quickly")
    return 0


def hostile_sizes(data: dict) -> list[str]:
    """CX-2 resource test: hostile sizes are malformed (R1) within a small time budget."""
    import time
    v = data["vectors"][0]
    leaf = json.loads(v["header"])[0]
    cases = {
        "1 MB header": '["' + "A" * (1 << 20) + '"]',
        "100 certificates": json.dumps([leaf] * 100),
        "100 entries within 8 KiB": json.dumps(["AA"] * 100),
        "1 MB of nested JSON arrays": "[" * (1 << 20),
    }
    out = []
    for name, header in cases.items():
        start = time.monotonic()
        try:
            r = delegation_ref.verify(header, data["trust_bundle_pem"], v["now"], v["revocation"], v["peer_spiffe_id"], v["token_sub"],
                                      v["request"])
            got = (r.reason, r.rule)
        except Exception as e:
            got = (f"exception:{type(e).__name__}", "")
        took = time.monotonic() - start
        if got != ("malformed", "R1") or took > 1.0:
            out.append(f"hostile size {name}: {got} in {took:.3f} s")
    return out


if __name__ == "__main__":
    sys.exit(main())
