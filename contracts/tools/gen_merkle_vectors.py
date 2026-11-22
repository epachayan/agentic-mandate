"""Merkle tree vectors for the audit log (contracts/delegation.md section 9, ADR D26).

Written from the RFC 6962 section 2.1 definitions, as directly as possible (recursion over lists,
no stored nodes), so it shares nothing with the Go implementation it checks. Leaf inputs are 32-byte
values like an audit entry_hash. Also pins the RFC 6962 reference tree of eight leaves.

    python contracts/tools/gen_merkle_vectors.py        # writes contracts/testdata/merkle-vectors.json
    python contracts/tools/gen_merkle_vectors.py --check
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import sys

OUT = pathlib.Path(__file__).resolve().parents[1] / "testdata" / "merkle-vectors.json"


def h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def k_of(n: int) -> int:
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(d: list[bytes]) -> bytes:
    if not d:
        return h(b"")
    if len(d) == 1:
        return h(b"\x00" + d[0])
    k = k_of(len(d))
    return h(b"\x01" + mth(d[:k]) + mth(d[k:]))


def path(m: int, d: list[bytes]) -> list[bytes]:
    if len(d) == 1:
        return []
    k = k_of(len(d))
    if m < k:
        return [*path(m, d[:k]), mth(d[k:])]
    return [*path(m - k, d[k:]), mth(d[:k])]


def subproof(m: int, d: list[bytes], b: bool) -> list[bytes]:
    n = len(d)
    if m == n:
        return [] if b else [mth(d)]
    k = k_of(n)
    if m <= k:
        return [*subproof(m, d[:k], b), mth(d[k:])]
    return [*subproof(m - k, d[k:], False), mth(d[:k])]


def leaf_input(i: int) -> bytes:
    return h(f"mandate-merkle-vector/{i}".encode())


# RFC 6962 reference inputs (the eight leaves used by the Certificate Transparency test suites)
RFC_LEAVES = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
              b"\x50\x51\x52\x53\x54\x55\x56\x57", bytes(range(0x60, 0x70))]


def build() -> dict:
    leaves = [leaf_input(i) for i in range(70)]
    x = lambda b: b.hex()  # noqa: E731
    roots = [{"size": n, "root": x(mth(leaves[:n]))} for n in range(0, 70)]
    inclusion = [{"index": m, "size": n, "path": [x(p) for p in path(m, leaves[:n])]}
                 for n in [*list(range(1, 18)), 31, 32, 33, 69] for m in range(n)]
    consistency = [{"first": m, "second": n, "proof": [x(p) for p in subproof(m, leaves[:n], True)]}
                   for n in [*list(range(1, 18)), 32, 33, 69] for m in range(1, n + 1)]
    return {
        "description": "RFC 6962 Merkle tree vectors; leaf i input = SHA-256('mandate-merkle-vector/<i>'), hex",
        "leaf_inputs": [x(b) for b in leaves],
        "roots": roots, "inclusion": inclusion, "consistency": consistency,
        "rfc6962_reference": {"leaf_inputs": [x(b) for b in RFC_LEAVES],
                              "roots": [x(mth(RFC_LEAVES[:n])) for n in range(1, 9)]},
    }


def main() -> int:
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if "--check" in sys.argv:
        ok = OUT.read_text(encoding="utf-8") == text
        print("ok   merkle vectors regenerate identically" if ok else "FAIL merkle vectors differ from the generator")
        return 0 if ok else 1
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
