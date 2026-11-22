"""Cross-language check of Go-issued delegation samples (contracts/testdata/generated/trust-*.json).

The trust authority's tests write real certificates and a signed revocation list. This script runs
the Python reference verifier over them and checks the list's ES256 signature against the
published JWKS, so a Go-issued certificate that only Go can read fails the contract gate.
"""

from __future__ import annotations

import base64
import json
import sys
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

sys.path.insert(0, str(Path(__file__).resolve().parent))
import delegation_ref

SAMPLE = Path(__file__).resolve().parents[1] / "testdata" / "generated" / "trust-certificates.json"


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify_jws(jws: str, jwks: dict, typ: str) -> dict:
    head_b64, payload_b64, sig_b64 = jws.split(".")
    head = json.loads(b64d(head_b64))
    if head.get("alg") != "ES256" or head.get("typ") != typ:
        raise ValueError(f"header {head}")
    jwk = next(k for k in jwks["keys"] if k["kid"] == head["kid"])
    pub = ec.EllipticCurvePublicNumbers(int.from_bytes(b64d(jwk["x"]), "big"), int.from_bytes(b64d(jwk["y"]), "big"), ec.SECP256R1()).public_key()
    sig = b64d(sig_b64)
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    pub.verify(der, f"{head_b64}.{payload_b64}".encode(), ec.ECDSA(hashes.SHA256()))
    return json.loads(b64d(payload_b64))


def main() -> int:
    if not SAMPLE.exists():
        print(f"FAIL missing {SAMPLE.name}: run `make trust` first")
        return 1
    s = json.loads(SAMPLE.read_text(encoding="utf-8"))
    failures = 0
    try:
        lst = verify_jws(s["revocation_list"], s["revocation_jwks"], "mandate-revocations+jwt")
    except (ValueError, InvalidSignature, StopIteration) as e:
        print(f"FAIL revocation list signature: {e!r}")
        return 1
    print(f"ok   revocation list signature (number {lst['number']}, {len(lst['serials'])} serial(s))")
    # Verify as of the moment the samples were issued: payment certificates live 10 minutes.
    now = int(datetime.fromisoformat(s["generated_at"].replace("Z", "+00:00")).timestamp()) + 5
    rev = {"serials": lst["serials"], "issued_at": now}
    pay = s["payment_request"]
    checks = [
        ("run header", s["run_header"], {"scope": "mail:read"}, "accept"),
        ("payment header", s["payment_header"], {"scope": "payments:initiate", "payment": {k: pay[k] for k in ("payee_id", "currency", "amount_minor")}}, "accept"),
        ("payment header above ceiling", s["payment_header"], {"scope": "payments:initiate", "payment": {**{k: pay[k] for k in ("payee_id", "currency")}, "amount_minor": pay["amount_minor"] + 1}}, "amount_exceeds"),
        ("revoked run header", s["revoked_header"], {"scope": "mail:read"}, "revoked"),
    ]
    for name, header, req, want in checks:
        r = delegation_ref.verify(header, s["trust_bundle_pem"], now, rev, s["peer_spiffe_id"], s["token_sub"], req)
        ok = r.reason == want
        failures += not ok
        print(f"{'ok' if ok else 'FAIL':4} {name}: {r.reason} (want {want})")
    if s["revoked_serial"] not in lst["serials"]:
        print("FAIL revoked serial missing from the signed list")
        failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
