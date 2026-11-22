"""Generate contracts/testdata/delegation-vectors.json (golden vectors for contracts/delegation.md).

Reproducible: every private key is derived from a label (scalar = SHA-256("mandate-delegation-vectors/"
+ label) mod n), serials come from the same kind of hash, `now` is fixed, and all ECDSA signatures use
RFC 6979 deterministic nonces. Running this twice gives byte-identical output.

Each vector's `expected` is written next to its construction ("built with a wider scope, so
scope_widening"); it is never obtained by running a verifier. Cases the `cryptography` builder
refuses to produce (duplicate extensions, an ecdsa-with-SHA1 signature, bytes changed after
signing) are assembled with contracts/tools/derlite.py.

Certificates live only as PEM strings inside the JSON. Nothing is written as a .pem file.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.name import _ASN1Type
from cryptography.x509.oid import NameOID, ObjectIdentifier

sys.path.insert(0, str(Path(__file__).resolve().parent))
import derlite
from delegation_ref import CLAIMS_OID, canonical, encode_header

OUT = Path(__file__).resolve().parents[1] / "testdata" / "delegation-vectors.json"

NOW = datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)
NOW_TS = int(NOW.timestamp())
TD = "spiffe://mandate.internal"
WORKLOAD = f"{TD}/ns/mandate/sa/orchestrator"
OTHER_WORKLOAD = f"{TD}/ns/mandate/sa/gateway"
SUB = "4f1c2a9e-7d0b-4c33-9a55-0e2f6b8d1a10"
OTHER_SUB = "8b7a6c5d-1e2f-4a3b-9c8d-7e6f5a4b3c2d"
RUN_ID = "run_Q2xhdWRlQ29kZVRlc3QwMQ"
OTHER_RUN = "run_T3RoZXJSdW5JZGVudGlmaWVy"
RUN_SCOPES = sorted(["mail:read", "approvals:request", "notify:send", "payees:read", "payments:initiate"])
RUN_CEILING = 10_000_000
PAYEE = "pye_bescom_0001"
AMOUNT = 245_000
CURRENCY = "INR"
ECDSA_SHA1 = "1.2.840.10045.4.1"
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def key(label: str) -> ec.EllipticCurvePrivateKey:
    d = int.from_bytes(hashlib.sha256(f"mandate-delegation-vectors/{label}".encode()).digest(), "big") % (P256_N - 1) + 1
    return ec.derive_private_key(d, ec.SECP256R1())


def serial(label: str) -> int:
    s = int.from_bytes(hashlib.sha256(f"mandate-delegation-serial/{label}".encode()).digest()[:16], "big")
    return (s & ((1 << 127) - 1)) or 1


def name(cn: str, ou: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mandate"),
                      x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def pem(d: bytes) -> str:
    return x509.load_der_x509_certificate(d).public_bytes(serialization.Encoding.PEM).decode()


def b64(d: bytes) -> str:
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


@dataclass(frozen=True)
class CA:
    key: ec.EllipticCurvePrivateKey
    name: x509.Name
    der: bytes


def make_root(label: str) -> CA:
    k = key(label)
    n = name(f"Mandate Agent Root {label}", "trust-root")
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
         .serial_number(serial(label)).not_valid_before(datetime(2026, 1, 1, tzinfo=UTC))
         .not_valid_after(datetime(2036, 1, 1, tzinfo=UTC))
         .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
         .sign(k, hashes.SHA256(), ecdsa_deterministic=True))
    return CA(k, n, der(c))


def make_intermediate(label: str, root: CA, cn: str = "Mandate Trust Authority") -> CA:
    k = key(label)
    n = name(cn, "trust-authority")
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(root.name).public_key(k.public_key())
         .serial_number(serial(label)).not_valid_before(datetime(2026, 10, 1, tzinfo=UTC))
         .not_valid_after(datetime(2027, 10, 1, tzinfo=UTC))
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root.key.public_key()), critical=False)
         .sign(root.key, hashes.SHA256(), ecdsa_deterministic=True))
    return CA(k, n, der(c))


ROOT = make_root("root")
INTER = make_intermediate("intermediate", ROOT)
OTHER_ROOT = make_root("other-root")
FOREIGN_INTER = make_intermediate("foreign-intermediate", OTHER_ROOT)     # same name, other root
ROGUE_INTER = make_intermediate("rogue-intermediate", ROOT, "Mandate Rogue Intermediate")  # our root, not in bundle
ROGUE_SAME_NAME = make_intermediate("rogue-same-name", ROOT)  # our root, our intermediate's name, another key
SVID_KEY = key("svid-orchestrator")
BUNDLE_PEM = pem(ROOT.der) + pem(INTER.der)


@dataclass
class Agent:
    """Description of one agent certificate. Defaults build a valid run certificate."""
    label: str
    kind: str = "run"
    claims: dict = field(default_factory=dict)       # overrides merged into the defaults
    drop_claims: tuple[str, ...] = ()
    claims_raw: bytes | None = None                  # exact extension payload, bypassing canonical JSON
    sans: list[x509.GeneralName] | None = None
    not_before: datetime = NOW - timedelta(seconds=60)
    not_after: datetime = NOW + timedelta(seconds=1740)
    issuer: CA = INTER
    public_key: Any = None
    hash_alg: hashes.HashAlgorithm = field(default_factory=hashes.SHA256)
    claims_critical: bool = True
    include_claims: bool = True
    ca: bool = False
    include_bc: bool = True
    extra: list[tuple[x509.ExtensionType, bool]] = field(default_factory=list)
    run_san: str = ""

    def serial(self) -> int:
        return serial(self.label)

    def claim_set(self, parent: dict | None = None) -> dict:
        jti = format(self.serial(), "x")
        if self.kind == "run":
            c = {"v": 1, "kind": "run", "sub": SUB, "workload": WORKLOAD, "run_id": RUN_ID, "scopes": RUN_SCOPES,
                 "currency": CURRENCY, "max_amount_minor": RUN_CEILING, "jti": jti}
        else:
            c = {"v": 1, "kind": "payment", "sub": SUB, "workload": WORKLOAD, "run_id": RUN_ID,
                 "scopes": ["payments:initiate"], "currency": CURRENCY, "max_amount_minor": AMOUNT,
                 "payee_id": PAYEE, "parent_serial": (parent or {}).get("jti", ""), "jti": jti}
        c.update(self.claims)
        for k in self.drop_claims:
            c.pop(k, None)
        return c

    def build(self, parent: dict | None = None) -> tuple[bytes, dict]:
        c = self.claim_set(parent)
        default_san = f"{c['workload']}/run/{c['run_id']}" if self.kind == "run" else f"{self.run_san}/pay/1"
        sans = self.sans if self.sans is not None else [x509.UniformResourceIdentifier(default_san)]
        b = (x509.CertificateBuilder().subject_name(name(format(self.serial(), "x"), "agent"))
             .issuer_name(self.issuer.name).public_key(self.public_key or SVID_KEY.public_key())
             .serial_number(self.serial()).not_valid_before(self.not_before).not_valid_after(self.not_after))
        if self.include_bc:
            b = b.add_extension(x509.BasicConstraints(ca=self.ca, path_length=None), critical=True)
        b = b.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        if sans:
            b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        if self.include_claims:
            payload = self.claims_raw if self.claims_raw is not None else canonical(c)
            b = b.add_extension(x509.UnrecognizedExtension(ObjectIdentifier(CLAIMS_OID), derlite.encode(derlite.OCTET_STRING, payload)),
                                critical=self.claims_critical)
        for ext, crit in self.extra:
            b = b.add_extension(ext, critical=crit)
        cert = b.sign(self.issuer.key, self.hash_alg, ecdsa_deterministic=True)
        return der(cert), c


def resign(d: bytes, signer: ec.EllipticCurvePrivateKey, *, sig_oid: str = ECDSA_SHA256,
           hash_alg: hashes.HashAlgorithm | None = None, duplicate_oid: str | None = None) -> bytes:
    """Rebuild a certificate's TBS (optionally duplicating one extension and changing the signature
    algorithm) and sign it again. Used for shapes the cryptography builder refuses to emit."""
    tbs, _, _ = derlite.split_certificate(d)
    fields = derlite.tbs_fields(tbs)
    alg = derlite.encode(derlite.SEQUENCE, derlite.encode_oid(sig_oid))
    out = []
    for i, f in enumerate(fields):
        if i == 2:  # version [0], serialNumber, signature AlgorithmIdentifier
            out.append(alg)
        elif f.tag == derlite.CTX3 and duplicate_oid:
            seq = derlite.read_exactly_one(f.value)
            exts = derlite.children(seq.value)
            dup = [e for e in exts if derlite.decode_oid(derlite.children(e.value)[0].value) == duplicate_oid]
            body = b"".join(e.encode() for e in exts + dup[:1])
            out.append(derlite.encode(derlite.CTX3, derlite.encode(derlite.SEQUENCE, body)))
        else:
            out.append(f.encode())
    new_tbs = derlite.encode(derlite.SEQUENCE, b"".join(out))
    h = hash_alg or hashes.SHA256()
    sig = signer.sign(new_tbs, ec.ECDSA(h, deterministic_signing=True))
    return derlite.rebuild_certificate(new_tbs, alg, sig)


# ---- vector assembly ---------------------------------------------------------------------------

RUN_REQ = {"scope": "mail:read"}
PAY_REQ = {"scope": "payments:initiate", "payment": {"payee_id": PAYEE, "currency": CURRENCY, "amount_minor": AMOUNT}}
FRESH = {"serials": [], "issued_at": NOW_TS - 5}

VECTORS: list[dict] = []


def add(vid: str, description: str, chain: list[bytes], expected: str, rule: str, *, header: str | None = None,
        request: dict | None = None, revocation: dict | None = None, peer: str = WORKLOAD, sub: str = SUB,
        bundle: str | None = None) -> None:
    v = {
        "id": vid, "description": description, "expected": expected, "expected_rule": rule,
        "header": header if header is not None else encode_header(chain),
        "chain_pem": [pem(c) for c in chain if _parses(c)],
        "now": NOW_TS, "revocation": revocation or FRESH, "max_staleness_seconds": 30,
        "peer_spiffe_id": peer, "token_sub": sub, "request": request or RUN_REQ,
    }
    if bundle is not None:
        v["trust_bundle_pem"] = bundle  # overrides the file-level bundle for this vector
    VECTORS.append(v)


def _parses(d: bytes) -> bool:
    try:
        x509.load_der_x509_certificate(d)
        return True
    except ValueError:
        return False


def run(label: str = "run", **kw: Any) -> tuple[bytes, dict]:
    return Agent(label, **kw).build()


def payment(parent: tuple[bytes, dict], label: str = "pay", **kw: Any) -> tuple[bytes, dict]:
    pclaims = parent[1]
    run_san = f"{pclaims['workload']}/run/{pclaims['run_id']}"
    kw.setdefault("not_after", NOW + timedelta(seconds=570))
    kw.setdefault("not_before", NOW - timedelta(seconds=30))
    return Agent(label, kind="payment", run_san=run_san, **kw).build(pclaims)


def build() -> dict:
    VECTORS.clear()
    I = INTER.der
    R = run()
    P = payment(R)
    runr, pay = R[0], P[0]
    sx = lambda c: c[1]["jti"]  # noqa: E731

    # -- accepted ---------------------------------------------------------------------------
    add("accept_run", "valid run certificate used for mail:read", [runr, I], "accept", "")
    add("accept_run_payees", "valid run certificate used for payees:read", [runr, I], "accept", "", request={"scope": "payees:read"})
    add("accept_payment", "valid payment certificate with its run parent, payment within the ceiling", [pay, runr, I], "accept", "", request=PAY_REQ)
    add("accept_payment_equal", "payment certificate whose ceiling, currency and expiry equal the parent's (equal is allowed)",
        [payment(R, "pay-equal", claims={"max_amount_minor": RUN_CEILING}, not_after=NOW + timedelta(seconds=1740))[0], runr, I],
        "accept", "", request={**PAY_REQ, "payment": {**PAY_REQ["payment"], "amount_minor": RUN_CEILING}})
    add("accept_leeway", "leaf expired 20 s ago, inside the 30 s leeway", [run("run-leeway", not_after=NOW - timedelta(seconds=20))[0], I], "accept", "")

    # -- R1 parse and structure -------------------------------------------------------------
    add("r1_bad_base64", "header entry is not base64url", [], "malformed", "R1", header=json.dumps([b64(runr), "!!notbase64!!"]))
    add("r1_not_json", "comma-separated entries instead of a JSON array", [], "malformed", "R1", header=b64(runr) + "," + b64(I))
    add("r1_not_strings", "JSON array holding a number", [], "malformed", "R1", header=json.dumps([b64(runr), 7]))
    add("r1_object", "JSON object instead of an array", [], "malformed", "R1", header=json.dumps({"leaf": b64(runr), "intermediate": b64(I)}))
    add("r1_single_entry", "only the leaf, no intermediate", [runr], "malformed", "R1")
    add("r1_four_entries", "an extra unrelated certificate makes four entries", [pay, runr, run("run-extra")[0], I], "malformed", "R1", request=PAY_REQ)
    add("r1_too_large", "header above 8192 bytes", [], "malformed", "R1", header=json.dumps([b64(runr), b64(I), "A" * 8200]))
    add("r1_not_der", "entry decodes but is not a certificate", [], "malformed", "R1", header=json.dumps([b64(b"\x30\x03\x02\x01\x01"), b64(I)]))
    add("r1_duplicate_entry", "the leaf presented twice", [runr, runr, I], "malformed", "R1")
    add("r1_wrong_order", "intermediate first, leaf last", [I, runr], "malformed", "R1")
    add("r7_payment_chain_swapped", "payment chain presented as parent, leaf, intermediate: issuer names still line up (R1 checks names only), so the run leaf arrives with a parent", [runr, pay, I], "lineage_invalid", "R7", request=PAY_REQ)
    unrelated = make_root("unrelated-self-signed").der
    add("r1_unrelated_middle", "an unrelated self-signed certificate in the parent position", [pay, unrelated, I], "malformed", "R1", request=PAY_REQ)
    add("r1_duplicate_extension", "claims extension present twice (built with derlite and re-signed)",
        [resign(runr, INTER.key, duplicate_oid=CLAIMS_OID), I], "malformed", "R1")

    # -- R2 path ----------------------------------------------------------------------------
    add("r2_wrong_root", "chain under an intermediate of another root (same names)",
        [run("run-foreign", issuer=FOREIGN_INTER)[0], FOREIGN_INTER.der], "untrusted_path", "R2")
    add("r2_unknown_intermediate", "intermediate signed by our root but not in the trust bundle",
        [run("run-rogue", issuer=ROGUE_INTER)[0], ROGUE_INTER.der], "untrusted_path", "R2")
    add("r4_payment_other_signer", "payment certificate signed by an intermediate key other than the trust authority's (same name, under our root)",
        [payment(R, "pay-rogue", issuer=CA(ROGUE_SAME_NAME.key, INTER.name, ROGUE_SAME_NAME.der))[0], runr, I], "bad_signature", "R4", request=PAY_REQ)
    add("r2_agent_ca_true", "agent certificate with CA=true", [run("run-ca", ca=True)[0], I], "untrusted_path", "R2")
    add("r2_no_basic_constraints", "agent certificate without BasicConstraints", [run("run-nobc", include_bc=False)[0], I], "untrusted_path", "R2")

    # -- R3 validity ------------------------------------------------------------------------
    add("r3_expired_leaf", "run certificate expired 60 s ago", [run("run-expired", not_before=NOW - timedelta(seconds=1800), not_after=NOW - timedelta(seconds=60))[0], I], "expired", "R3")
    add("r3_not_yet_valid", "run certificate valid from 120 s in the future", [run("run-future", not_before=NOW + timedelta(seconds=120))[0], I], "not_yet_valid", "R3")
    Rold = run("run-old", not_before=NOW - timedelta(seconds=1800), not_after=NOW - timedelta(seconds=90))
    add("r3_expired_parent", "payment certificate whose run parent expired",
        [payment(Rold, "pay-old-parent")[0], Rold[0], I], "expired", "R3", request=PAY_REQ)

    # -- R4 signatures ----------------------------------------------------------------------
    add("r4_sha384", "agent certificate signed with ecdsa-with-SHA384 by the intermediate key",
        [run("run-sha384", hash_alg=hashes.SHA384())[0], I], "bad_signature", "R4")
    add("r4_sha1", "agent certificate signed with ecdsa-with-SHA1 by the intermediate key (derlite)",
        [resign(run("run-sha1")[0], INTER.key, sig_oid=ECDSA_SHA1, hash_alg=hashes.SHA1()), I], "bad_signature", "R4")
    add("r4_rsa_public_key", "agent certificate carrying an RSA public key instead of P-256",
        [run("run-rsa", public_key=_fixed_rsa_public())[0], I], "bad_signature", "R4")
    add("r4_forged_same_name", "certificate claiming our intermediate as issuer but signed by another key",
        [run("run-forged", issuer=CA(key("forger"), INTER.name, I))[0], I], "bad_signature", "R4")
    add("r4_tampered_claims", "one byte of the claims changed after signing", [_tamper(runr), I], "bad_signature", "R4")

    # -- R5 URI SAN -------------------------------------------------------------------------
    add("r5_two_uris", "two URI SANs", [run("run-2san", sans=[x509.UniformResourceIdentifier(f"{WORKLOAD}/run/{RUN_ID}"),
                                                             x509.UniformResourceIdentifier(f"{WORKLOAD}/run/x")])[0], I], "bad_san", "R5")
    add("r5_no_san", "no SubjectAltName at all", [run("run-0san", sans=[])[0], I], "bad_san", "R5")
    add("r5_dns_name", "a DNS name next to the URI", [run("run-dns", sans=[x509.UniformResourceIdentifier(f"{WORKLOAD}/run/{RUN_ID}"),
                                                                       x509.DNSName("orchestrator.mandate.internal")])[0], I], "bad_san", "R5")
    add("r5_traversal", "URI SAN with a .. segment", [run("run-dotdot", sans=[x509.UniformResourceIdentifier(f"{WORKLOAD}/run/../{RUN_ID}")])[0], I], "bad_san", "R5")
    add("r5_not_spiffe", "https URI instead of spiffe", [run("run-https", sans=[x509.UniformResourceIdentifier("https://mandate.internal/run/x")])[0], I], "bad_san", "R5")

    # -- R6 claims extension ----------------------------------------------------------------
    add("r6_missing", "no claims extension", [run("run-noext", include_claims=False)[0], I], "bad_extension", "R6")
    add("r6_not_critical", "claims extension marked non-critical", [run("run-noncrit", claims_critical=False)[0], I], "bad_extension", "R6")
    add("r6_unknown_critical", "an unknown critical extension next to the claims",
        [run("run-unkcrit", extra=[(x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.4.1.55555.1"), b"\x05\x00"), True)])[0], I],
        "bad_extension", "R6")
    add("r6_version_2", "claims with v=2", [run("run-v2", claims={"v": 2})[0], I], "bad_extension", "R6")
    add("r6_not_canonical", "claims JSON with whitespace (not canonical)",
        [run("run-ws", claims_raw=json.dumps(Agent("run-ws").claim_set(), sort_keys=True).encode())[0], I], "bad_extension", "R6")
    add("r6_jti_mismatch", "jti differs from the serial", [run("run-jti", claims={"jti": "abc"})[0], I], "bad_extension", "R6")
    add("r6_unknown_scope", "a scope outside the vocabulary", [run("run-scope", claims={"scopes": sorted([*RUN_SCOPES, "payments:any"])})[0], I], "bad_extension", "R6")
    add("r6_run_money_missing", "run certificate with payments:initiate but no ceiling", [run("run-nomoney", drop_claims=("max_amount_minor",))[0], I], "bad_extension", "R6")
    add("r6_float_amount", "payment ceiling written as a float",
        [payment(R, "pay-float", claims_raw=canonical(Agent("pay-float", kind="payment").claim_set(R[1])).replace(b'"max_amount_minor":245000', b'"max_amount_minor":2450.5'))[0], runr, I],
        "bad_extension", "R6", request=PAY_REQ)

    # -- R7 kind and lineage ----------------------------------------------------------------
    add("r7_payment_without_parent", "payment certificate presented without its run parent", [pay, I], "lineage_invalid", "R7", request=PAY_REQ)
    add("r7_run_with_parent", "run certificate presented with a parent", [run("run-child")[0], runr, I], "lineage_invalid", "R7")
    R2 = run("run-second")
    add("r7_parent_serial_mismatch", "payment's parent_serial names another certificate than the one presented",
        [pay, R2[0], I], "lineage_invalid", "R7", request=PAY_REQ)
    Rother = run("run-otherrun", claims={"run_id": OTHER_RUN})
    add("r7_parent_other_run", "parent belongs to another run",
        [payment(Rother, "pay-otherrun", claims={"run_id": RUN_ID})[0], Rother[0], I], "lineage_invalid", "R7", request=PAY_REQ)
    Rwl = run("run-otherwl", claims={"workload": OTHER_WORKLOAD})
    add("r7_parent_other_workload", "parent issued to another workload",
        [payment(Rwl, "pay-otherwl", claims={"workload": WORKLOAD}, sans=[x509.UniformResourceIdentifier(f"{OTHER_WORKLOAD}/run/{RUN_ID}/pay/1")])[0], Rwl[0], I],
        "lineage_invalid", "R7", request=PAY_REQ)
    Rsub = run("run-othersub", claims={"sub": OTHER_SUB})
    add("r7_parent_other_sub", "parent issued for another user",
        [payment(Rsub, "pay-othersub", claims={"sub": SUB})[0], Rsub[0], I], "lineage_invalid", "R7", request=PAY_REQ)
    Ppar = payment(R, "pay-as-parent")
    add("r7_parent_is_payment", "a payment certificate used as the parent of another payment certificate",
        [Agent("pay-grandchild", kind="payment", run_san=f"{WORKLOAD}/run/{RUN_ID}/pay/1", not_after=NOW + timedelta(seconds=500)).build(Ppar[1])[0], Ppar[0], I],
        "lineage_invalid", "R7", request=PAY_REQ)
    add("r7_san_run_id_mismatch", "run certificate whose SAN names another run than its claims",
        [run("run-sanmm", sans=[x509.UniformResourceIdentifier(f"{WORKLOAD}/run/{OTHER_RUN}")])[0], I], "lineage_invalid", "R7")
    add("r7_payment_san_mismatch", "payment SAN not under the parent's SAN",
        [payment(R, "pay-sanmm", sans=[x509.UniformResourceIdentifier(f"{WORKLOAD}/run/{OTHER_RUN}/pay/1")])[0], runr, I],
        "lineage_invalid", "R7", request=PAY_REQ)

    # -- R8 narrowing -----------------------------------------------------------------------
    Rnotify = run("run-notify", claims={"scopes": ["notify:send"]}, drop_claims=("currency", "max_amount_minor"))
    add("r8_scope_widening", "payment certificate (payments:initiate) under a run certificate that lacks payments:initiate",
        [payment(Rnotify, "pay-wide")[0], Rnotify[0], I], "scope_widening", "R8", request=PAY_REQ)
    add("r8_ttl_exceeds_parent", "payment certificate valid longer than its parent",
        [payment(R, "pay-long", not_after=NOW + timedelta(seconds=1800))[0], runr, I], "ttl_exceeds_parent", "R8", request=PAY_REQ)
    add("r8_ceiling_exceeds_parent", "payment ceiling above the run ceiling",
        [payment(R, "pay-big", claims={"max_amount_minor": RUN_CEILING + 1})[0], runr, I], "ceiling_exceeds_parent", "R8",
        request={**PAY_REQ, "payment": {**PAY_REQ["payment"], "amount_minor": RUN_CEILING + 1}})
    add("r8_currency_mismatch_parent", "payment currency differs from the run currency",
        [payment(R, "pay-usd", claims={"currency": "USD"})[0], runr, I], "currency_mismatch_parent", "R8",
        request={**PAY_REQ, "payment": {**PAY_REQ["payment"], "currency": "USD"}})

    # -- R9 revocation ----------------------------------------------------------------------
    add("r9_revoked_leaf", "run certificate on the revocation list", [runr, I], "revoked", "R9",
        revocation={"serials": [sx(R)], "issued_at": NOW_TS - 5})
    add("r9_revoked_parent", "run parent revoked; its payment certificate must fail", [pay, runr, I], "revoked", "R9", request=PAY_REQ,
        revocation={"serials": [sx(R)], "issued_at": NOW_TS - 5})
    add("r9_revoked_intermediate", "intermediate on the revocation list", [runr, I], "revoked", "R9",
        revocation={"serials": [format(serial("intermediate"), "x")], "issued_at": NOW_TS - 5})
    add("r9_stale_list", "newest revocation list is 31 s old", [runr, I], "revocation_stale", "R9",
        revocation={"serials": [], "issued_at": NOW_TS - 31})
    add("r9_list_at_bound", "revocation list exactly 30 s old is still fresh", [runr, I], "accept", "",
        revocation={"serials": [], "issued_at": NOW_TS - 30})

    # -- R10 binding ------------------------------------------------------------------------
    add("r10_wrong_peer", "delegation presented by the gateway's SVID", [runr, I], "peer_mismatch", "R10", peer=OTHER_WORKLOAD)
    add("r10_wrong_sub", "access token for another user", [runr, I], "sub_mismatch", "R10", sub=OTHER_SUB)

    # -- R11 authorization ------------------------------------------------------------------
    add("r11_scope_missing", "notify-only run certificate used to read mail", [Rnotify[0], I], "scope_missing", "R11")
    add("r11_run_for_payment", "run certificate used for a payment", [runr, I], "kind_mismatch", "R11", request=PAY_REQ)
    add("r11_other_payee", "payment request to another payee", [pay, runr, I], "payee_mismatch", "R11",
        request={**PAY_REQ, "payment": {**PAY_REQ["payment"], "payee_id": "pye_attacker_0001"}})
    add("r11_other_currency", "payment request in another currency", [pay, runr, I], "currency_mismatch", "R11",
        request={**PAY_REQ, "payment": {**PAY_REQ["payment"], "currency": "USD"}})
    add("r11_amount_above_ceiling", "payment request one minor unit above the ceiling", [pay, runr, I], "amount_exceeds", "R11",
        request={**PAY_REQ, "payment": {**PAY_REQ["payment"], "amount_minor": AMOUNT + 1}})

    review_vectors(I, R, P)

    return {
        "version": 1,
        "construction": "contracts/tools/gen_delegation_vectors.py (deterministic keys and signatures)",
        "claims_oid": CLAIMS_OID,
        "trust_bundle_pem": BUNDLE_PEM,
        "rules": "contracts/delegation.md section 6",
        "vectors": VECTORS,
    }


def tbs_edit(d: bytes, edit, signer: ec.EllipticCurvePrivateKey | None = None) -> bytes:
    """Rewrite a certificate's TBSCertificate fields with edit(fields) -> fields and sign the result
    with signer (default the intermediate) under the unchanged outer ecdsa-with-SHA256."""
    tbs, alg, _ = derlite.split_certificate(d)
    new_tbs = derlite.encode(derlite.SEQUENCE, b"".join(f.encode() for f in edit(derlite.tbs_fields(tbs))))
    sig = (signer or INTER.key).sign(new_tbs, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    return derlite.rebuild_certificate(new_tbs, alg.encode(), sig)


def ext_edit(d: bytes, edit, signer: ec.EllipticCurvePrivateKey | None = None) -> bytes:
    """Rewrite the extension list (raw Extension TLVs) with edit(exts) -> exts and re-sign."""
    def fields(fs: list[derlite.TLV]) -> list[derlite.TLV]:
        out = []
        for f in fs:
            if f.tag == derlite.CTX3:
                exts = edit(derlite.children(derlite.read_exactly_one(f.value).value))
                f = derlite.TLV(derlite.CTX3, derlite.encode(derlite.SEQUENCE, b"".join(e.encode() for e in exts)))
            out.append(f)
        return out
    return tbs_edit(d, fields, signer)


def ext_oid(e: derlite.TLV) -> str:
    return derlite.decode_oid(derlite.children(e.value)[0].value)


def ext_value(e: derlite.TLV) -> bytes:
    """The extnValue OCTET STRING content of a raw Extension."""
    return derlite.children(e.value)[-1].value


def make_ext(oid: str, value: bytes, critical: bool | None) -> derlite.TLV:
    """A raw Extension; critical=None leaves the DEFAULT out, False encodes BOOLEAN FALSE."""
    crit = b"" if critical is None else derlite.encode(derlite.BOOLEAN, b"\xff" if critical else b"\x00")
    return derlite.TLV(derlite.SEQUENCE, derlite.encode_oid(oid) + crit + derlite.encode(derlite.OCTET_STRING, value))


def review_vectors(I: bytes, R: tuple[bytes, dict], P: tuple[bytes, dict]) -> None:
    """Vectors from the CX-1 security reviews (findings CXR-01 to CXR-27)."""
    runr = R[0]

    # CXR-07: a version INTEGER beyond 32 bits is malformed, never an exception
    huge_version = derlite.TLV(0xA0, derlite.encode(0x02, b"\x01\x00\x00\x00\x00"))
    add("cx1_huge_version", "TBS version INTEGER 4294967296 (re-signed)",
        [tbs_edit(runr, lambda fs: [huge_version, *fs[1:]]), I], "malformed", "R1")

    # CXR-06: the claims extension value is one OCTET STRING and nothing after it
    def claims_plus_null(exts: list[derlite.TLV]) -> list[derlite.TLV]:
        return [make_ext(CLAIMS_OID, ext_value(e) + b"\x05\x00", True) if ext_oid(e) == CLAIMS_OID else e for e in exts]
    add("cx1_claims_trailing_null", "claims extension value = OCTET STRING(claims) followed by NULL (re-signed)",
        [ext_edit(runr, claims_plus_null), I], "bad_extension", "R6")

    # CXR-22: DER strictness of extensions is part of R1 (malformed) in every verifier
    def swap(oid: str, value: bytes | None = None, critical: bool | None = None, append: bytes = b""):
        def edit(exts: list[derlite.TLV]) -> list[derlite.TLV]:
            return [make_ext(oid, (ext_value(e) if value is None else value) + append, critical) if ext_oid(e) == oid else e for e in exts]
        return edit
    BC, KU, SAN = "2.5.29.19", "2.5.29.15", "2.5.29.17"
    seq = lambda *items: derlite.encode(derlite.SEQUENCE, b"".join(items))  # noqa: E731
    add("cx1_san_trailing_null", "SubjectAltName value = SEQUENCE followed by NULL (re-signed)",
        [ext_edit(runr, swap(SAN, append=b"\x05\x00")), I], "malformed", "R1")
    add("cx1_ku_trailing_null", "KeyUsage value = BIT STRING followed by NULL (re-signed)",
        [ext_edit(runr, swap(KU, critical=True, append=b"\x05\x00")), I], "malformed", "R1")
    add("cx1_bc_pathlen_without_ca", "agent BasicConstraints with pathLenConstraint 0 and no cA (re-signed)",
        [ext_edit(runr, swap(BC, seq(derlite.encode(0x02, b"\x00")), True)), I], "malformed", "R1")
    add("cx1_bc_pathlen_overflow", "agent BasicConstraints with pathLenConstraint 2^40 and no cA (re-signed)",
        [ext_edit(runr, swap(BC, seq(derlite.encode(0x02, b"\x01\x00\x00\x00\x00\x00")), True)), I], "malformed", "R1")
    add("cx1_bc_explicit_ca_false", "agent BasicConstraints encoding the DEFAULT cA FALSE (re-signed)",
        [ext_edit(runr, swap(BC, seq(derlite.encode(derlite.BOOLEAN, b"\x00")), True)), I], "malformed", "R1")
    add("cx1_explicit_critical_false", "an unknown extension that encodes the DEFAULT critical FALSE (re-signed)",
        [ext_edit(runr, lambda exts: [*exts, make_ext("1.3.6.1.4.1.55555.1", b"\x05\x00", False)]), I], "malformed", "R1")

    # CXR-13: TBSCertificate.signature must equal the outer signatureAlgorithm byte for byte
    sha1_alg = derlite.TLV(derlite.SEQUENCE, derlite.encode_oid(ECDSA_SHA1))
    add("cx1_inner_outer_algorithm_mismatch", "TBS signature field ecdsa-with-SHA1, outer ecdsa-with-SHA256, signed with SHA-256",
        [tbs_edit(runr, lambda fs: [*fs[:2], sha1_alg, *fs[3:]]), I], "malformed", "R1")

    # CXR-12, CXR-23: an OID is only an OID in an extnID field; unknown non-critical extensions are
    # allowed whatever their OID, unknown critical ones are bad_extension
    placeholder_der = bytes.fromhex("061488374d414e444154452d434c41494d532d4f4944")
    claims_der = derlite.encode_oid(CLAIMS_OID)
    uuid_oid = "2.25.1234567890123456789012345678901234567"
    add("cx1_shim_placeholder_in_opaque_extension", "non-critical extension whose value holds the bytes of Go's placeholder OID",
        [ext_edit(runr, lambda exts: [*exts, make_ext("1.2.3.4", placeholder_der, None)]), I], "accept", "")
    add("cx1_claims_oid_in_opaque_extension", "non-critical extension whose value holds the bytes of the claims OID",
        [ext_edit(runr, lambda exts: [*exts, make_ext("1.2.3.5", claims_der, None)]), I], "accept", "")
    add("cx1_noncritical_uuid_extension", "non-critical extension with another UUID-arc OID",
        [ext_edit(runr, lambda exts: [*exts, make_ext(uuid_oid, b"\x05\x00", None)]), I], "accept", "")
    add("cx1_critical_uuid_extension", "critical extension with another UUID-arc OID",
        [ext_edit(runr, lambda exts: [*exts, make_ext(uuid_oid, b"\x05\x00", True)]), I], "bad_extension", "R6")

    # CXR-08: in a payment chain the parent's SAN is also derived from the parent's claims
    wrong_san = f"{WORKLOAD}/run/wrong_run"
    Rsan = run("cx1-parent-san", sans=[x509.UniformResourceIdentifier(wrong_san)])
    Psan = Agent("cx1-pay-parent-san", kind="payment", run_san=wrong_san,
                 not_after=NOW + timedelta(seconds=570), not_before=NOW - timedelta(seconds=30)).build(Rsan[1])
    add("cx1_parent_san_claims_mismatch", "parent SAN names another run than the parent's claims; child SAN is under it",
        [Psan[0], Rsan[0], I], "lineage_invalid", "R7", request=PAY_REQ)

    # CXR-15: agent profile in R2: BasicConstraints critical; KeyUsage present, critical, digitalSignature only
    add("cx1_agent_no_key_usage", "agent certificate without KeyUsage (re-signed)",
        [ext_edit(runr, lambda exts: [e for e in exts if ext_oid(e) != KU]), I], "untrusted_path", "R2")
    add("cx1_agent_key_usage_not_critical", "agent KeyUsage marked non-critical (re-signed)",
        [ext_edit(runr, swap(KU, critical=None)), I], "untrusted_path", "R2")
    add("cx1_agent_key_usage_cert_sign", "agent KeyUsage digitalSignature and keyCertSign (re-signed)",
        [ext_edit(runr, swap(KU, bytes.fromhex("03020284"), True)), I], "untrusted_path", "R2")
    add("cx1_agent_bc_not_critical", "agent BasicConstraints marked non-critical (re-signed)",
        [ext_edit(runr, swap(BC, critical=None)), I], "untrusted_path", "R2")

    # CXR-25: issuer and subject Names are compared as encoded bytes, not semantically
    pname = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mandate", _ASN1Type.PrintableString),
                       x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "trust-authority", _ASN1Type.PrintableString),
                       x509.NameAttribute(NameOID.COMMON_NAME, "Mandate Trust Authority", _ASN1Type.PrintableString)])
    add("cx1_issuer_printablestring", "leaf issuer has the intermediate's names as PrintableString (subject is UTF8String)",
        [run("cx1-printable", issuer=CA(INTER.key, pname, I))[0], I], "malformed", "R1")

    # CXR-24: claims of the wrong JSON type are bad_extension in every verifier, never an exception
    def scopes_raw(label: str, scopes: Any) -> bytes:
        c = Agent(label).claim_set()
        c["scopes"] = scopes
        return canonical(c)
    add("cx1_scopes_nested_list", "claims scopes = [[\"mail:read\"]]",
        [run("cx1-scopes-list", claims_raw=scopes_raw("cx1-scopes-list", [["mail:read"]]))[0], I], "bad_extension", "R6")
    # CXR-05: a list stamped more than the 30 s leeway in the future is not fresh
    add("cx1_list_from_future", "revocation list issued_at one hour after now", [runr, I], "revocation_stale", "R9",
        revocation={"serials": [], "issued_at": NOW_TS + 3600})
    add("cx1_list_future_at_leeway", "revocation list issued_at exactly 30 s after now is still fresh", [runr, I], "accept", "",
        revocation={"serials": [], "issued_at": NOW_TS + 30})
    add("cx1_list_future_past_leeway", "revocation list issued_at 31 s after now", [runr, I], "revocation_stale", "R9",
        revocation={"serials": [], "issued_at": NOW_TS + 31})

    add("cx1_scopes_mixed_types", "claims scopes = [1, \"mail:read\"]",
        [run("cx1-scopes-mixed", claims_raw=scopes_raw("cx1-scopes-mixed", [1, "mail:read"]))[0], I], "bad_extension", "R6")

    cx2_vectors(I, runr)
    cx2_coverage_vectors(I, R)


CA_KEY_USAGE = x509.KeyUsage(False, False, False, False, False, True, True, False, False)


def cx2_intermediate(label: str, issuer_name: x509.Name, signer: Any, *, path_length: int = 0, not_after: datetime | None = None,
                     k: Any = None, key_usage: x509.KeyUsage | None = CA_KEY_USAGE, ku_critical: bool = True) -> CA:
    """A trust-authority intermediate with one property changed (CX-2 coverage; CX-5 KeyUsage)."""
    k = k or key(label)
    n = name("Mandate Trust Authority", "trust-authority")
    b = (x509.CertificateBuilder().subject_name(n).issuer_name(issuer_name).public_key(k.public_key())
         .serial_number(serial(label)).not_valid_before(datetime(2026, 10, 1, tzinfo=UTC))
         .not_valid_after(not_after or datetime(2027, 10, 1, tzinfo=UTC))
         .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True))
    if key_usage is not None:
        b = b.add_extension(key_usage, critical=ku_critical)
    return CA(k, n, der(b.sign(signer, hashes.SHA256(), ecdsa_deterministic=True)))


def cx2_coverage_vectors(I: bytes, R: tuple[bytes, dict]) -> None:
    """Conditions no earlier vector isolated (second review F16), so a mutation of each is caught."""
    runr = R[0]
    # R1 limits
    add("cx2_entry_too_large", "an entry of 2049 bytes of DER", [], "malformed", "R1", header=json.dumps([b64(runr), b64(b"\x30" * 2049)]))
    add("cx2_empty_array", "an empty JSON array", [], "malformed", "R1", header="[]")
    # R2, R3, R4 on the intermediate, each with its own trust bundle
    for vid, desc, inter, expected, rule in [
        ("cx2_intermediate_pathlen_1", "bundle intermediate with pathLen 1",
         cx2_intermediate("cx2-inter-pl1", ROOT.name, ROOT.key, path_length=1), "untrusted_path", "R2"),
        ("cx2_intermediate_from_other_root", "bundle intermediate issued by another root (other name)",
         cx2_intermediate("cx2-inter-other", name("Some Other Root", "trust-root"), OTHER_ROOT.key), "untrusted_path", "R2"),
        ("cx2_intermediate_expired", "bundle intermediate expired 60 s ago",
         cx2_intermediate("cx2-inter-old", ROOT.name, ROOT.key, not_after=NOW - timedelta(seconds=60)), "expired", "R3"),
        ("cx2_intermediate_bad_root_signature", "bundle intermediate naming our root but signed by another key",
         cx2_intermediate("cx2-inter-forged", ROOT.name, key("cx2-forged-root")), "bad_signature", "R4"),
        # CX-5: the intermediate's KeyUsage is present, critical, exactly keyCertSign and cRLSign
        ("cx5_intermediate_no_key_usage", "bundle intermediate without KeyUsage",
         cx2_intermediate("cx5-inter-noku", ROOT.name, ROOT.key, key_usage=None), "untrusted_path", "R2"),
        ("cx5_intermediate_ku_not_critical", "bundle intermediate KeyUsage marked non-critical",
         cx2_intermediate("cx5-inter-kunc", ROOT.name, ROOT.key, ku_critical=False), "untrusted_path", "R2"),
        ("cx5_intermediate_ku_cert_sign_only", "bundle intermediate KeyUsage keyCertSign without cRLSign",
         cx2_intermediate("cx5-inter-kucs", ROOT.name, ROOT.key,
                          key_usage=x509.KeyUsage(False, False, False, False, False, True, False, False, False)), "untrusted_path", "R2"),
        ("cx5_intermediate_ku_digital_signature", "bundle intermediate KeyUsage adds digitalSignature",
         cx2_intermediate("cx5-inter-kuds", ROOT.name, ROOT.key,
                          key_usage=x509.KeyUsage(True, False, False, False, False, True, True, False, False)), "untrusted_path", "R2"),
        ("cx2_intermediate_p384_key", "bundle intermediate with a P-384 key",
         cx2_intermediate("cx2-inter-p384", ROOT.name, ROOT.key, k=ec.derive_private_key(int.from_bytes(
             hashlib.sha256(b"mandate-delegation-vectors/cx2-p384").digest(), "big"), ec.SECP384R1())), "bad_signature", "R4"),
    ]:
        leaf = run("cx2-leaf-" + vid, issuer=inter)[0]
        add(vid, desc, [leaf, inter.der], expected, rule, bundle=pem(ROOT.der) + pem(inter.der))
    # R5 grammar
    base = f"{WORKLOAD}/run/{RUN_ID}"
    for vid, desc, uri in [
        ("cx2_san_query", "SAN URI with a query", base + "?x=1"),
        ("cx2_san_fragment", "SAN URI with a fragment", base + "#f"),
        ("cx2_san_percent_escape", "SAN URI with a (valid) percent escape", base.replace("run_", "run%5F", 1)),
        ("cx2_san_trailing_slash", "SAN URI with a trailing slash", base + "/"),
        ("cx2_san_uppercase_domain", "SAN URI with an upper-case trust domain", base.replace("mandate.internal", "Mandate.internal")),
    ]:
        add(vid, desc, [run("cx2-" + vid, sans=[x509.UniformResourceIdentifier(uri)])[0], I], "bad_san", "R5")
    add("cx2_san_email_type", "an email name next to the URI",
        [run("cx2-san-email", sans=[x509.UniformResourceIdentifier(base), x509.RFC822Name("a@mandate.internal")])[0], I], "bad_san", "R5")
    # R6 claim shapes
    for vid, desc, kw in [
        ("cx2_claims_unknown_key", "claims with an unknown key", {"claims": {"extra": 1}}),
        ("cx2_claims_empty_sub", "claims sub is empty", {"claims": {"sub": ""}}),
        ("cx2_claims_ceiling_zero", "run ceiling 0", {"claims": {"max_amount_minor": 0}}),
        ("cx2_claims_ceiling_too_big", "run ceiling 10^15 + 1", {"claims": {"max_amount_minor": 10**15 + 1}}),
        ("cx2_claims_unsorted_scopes", "scopes not sorted", {"claims": {"scopes": list(reversed(RUN_SCOPES))}}),
        ("cx2_claims_v_true", "v is the boolean true", {"claims": {"v": True}}),
        ("cx2_claims_currency_lower", "currency in lower case", {"claims": {"currency": "inr"}}),
        ("cx2_claims_workload_not_spiffe", "workload claim is not a SPIFFE ID (SAN still valid)",
         {"claims": {"workload": "https://x/y"}, "sans": [x509.UniformResourceIdentifier(base)]}),
    ]:
        add(vid, desc, [run("cx2-" + vid, **kw)[0], I], "bad_extension", "R6")
    dup = canonical(Agent("cx2-dup").claim_set()).replace(b'"sub":', b'"sub":"x","sub":', 1)
    add("cx2_claims_duplicate_key", "claims JSON with a duplicate key", [run("cx2-dup", claims_raw=dup)[0], I], "bad_extension", "R6")
    for vid, desc, kw in [
        ("cx2_claims_bad_parent_serial", "payment parent_serial with a leading zero", {"claims": {"parent_serial": "0" + R[1]["jti"]}}),
        ("cx2_claims_payment_two_scopes", "payment certificate with two scopes", {"claims": {"scopes": ["payees:read", "payments:initiate"]}}),
        ("cx2_claims_payment_no_payee", "payment certificate without payee_id", {"drop_claims": ("payee_id",)}),
    ]:
        add(vid, desc, [payment(R, "cx2-" + vid, **kw)[0], runr, I], "bad_extension", "R6", request=PAY_REQ)


def cx2_vectors(I: bytes, runr: bytes) -> None:
    """R1 parse rules found by the CX-2 differential test (contracts/tools/delegation_diff.py): Go's
    x509 parser is the reference for syntax; Python and C# check the same explicitly. The leaf's TBS
    fields are 0 version, 1 serial, 2 signature, 3 issuer, 4 validity, 5 subject, 6 SPKI, 7 [3]."""
    T = derlite.TLV
    enc = derlite.encode
    SEQ, SET, OIDT = derlite.SEQUENCE, 0x31, derlite.OID

    def spki(alg: bytes, point: bytes) -> T:
        return T(SEQ, enc(SEQ, alg) + enc(derlite.BIT_STRING, b"\x00" + point))

    def with_field(i: int, value: T):
        return lambda fs: [*fs[:i], value, *fs[i + 1:]]

    ec = derlite.encode_oid("1.2.840.10045.2.1")
    p256 = derlite.encode_oid("1.2.840.10045.3.1.7")
    point = derlite.children(derlite.tbs_fields(derlite.split_certificate(runr)[0])[6].value)[1].value[1:]
    off_curve = point[:-1] + bytes([point[-1] ^ 1])
    for vid, desc, key_info, expected, rule in [
        ("cx2_ec_point_not_on_curve", "subject key: a P-256 point that is not on the curve", spki(ec + p256, off_curve), "malformed", "R1"),
        ("cx2_ec_point_compressed", "subject key: a compressed P-256 point", spki(ec + p256, bytes([2 + (point[-1] & 1)]) + point[1:33]), "malformed", "R1"),
        ("cx2_ec_unknown_curve", "subject key: an EC key on an unknown named curve", spki(ec + derlite.encode_oid("1.2.840.10045.3.1.71"), point), "malformed", "R1"),
        ("cx2_unknown_key_algorithm", "subject key of an unknown algorithm: parses, refused by R4", spki(derlite.encode_oid("1.2.840.12093.2.1") + p256, point), "bad_signature", "R4"),
    ]:
        add(vid, desc + " (re-signed)", [tbs_edit(runr, with_field(6, key_info)), I], expected, rule)

    def name(*atvs: tuple[bytes, int, bytes]) -> T:
        return T(SEQ, b"".join(enc(SET, enc(SEQ, oid + enc(tag, val))) for oid, tag, val in atvs))

    O, OU, CN = (derlite.encode_oid(o) for o in ("2.5.4.10", "2.5.4.11", "2.5.4.3"))
    for vid, desc, atv in [
        ("cx2_name_invalid_utf8", "subject CN UTF8String with an invalid byte", (CN, 0x0C, b"\xff\xfe")),
        ("cx2_name_bad_printable", "subject CN PrintableString with '@'", (CN, 0x13, b"agent@x")),
        ("cx2_name_bmp_odd_length", "subject CN BMPString of odd length", (CN, 0x1E, b"\x00a\x00")),
        ("cx2_name_bmp_surrogate", "subject CN BMPString with a lone surrogate", (CN, 0x1E, b"\xd8\x00")),
        ("cx2_name_oid_not_minimal", "subject attribute type OID with a non-minimal arc", (enc(OIDT, b"\x55\x80\x04\x03"), 0x0C, b"x")),
    ]:
        subject = name((O, 0x0C, b"Mandate"), (OU, 0x0C, b"agent"), atv)
        add(vid, desc + " (re-signed)", [tbs_edit(runr, with_field(5, subject)), I], "malformed", "R1")
    # CX-5: R2 now enforces the agent subject (contract section 2), so this name is refused there
    add("cx2_name_other_type_kept", "subject attribute of another ASN.1 type (kept as data by R1): R2 refuses the agent subject",
        [tbs_edit(runr, with_field(5, name((O, 0x0C, b"Mandate"), (OU, 0x0C, b"agent"), (CN, 0x0E, b"x")))), I], "untrusted_path", "R2")

    # CX-5: agent subject is exactly O=Mandate, OU=agent, CN=<serial_hex>, PrintableString or UTF8String
    sx = format(x509.load_der_x509_certificate(runr).serial_number, "x").encode()
    # DER SET OF order: the shorter OU attribute sorts first
    two = T(SEQ, enc(SET, enc(SEQ, OU + enc(0x0C, b"agent")) + enc(SEQ, O + enc(0x0C, b"Mandate"))) + enc(SET, enc(SEQ, CN + enc(0x0C, sx))))
    for vid, desc, subject, expected, rule in [
        ("cx5_agent_subject_printable", "agent subject as PrintableString (as Go's encoder emits)",
         name((O, 0x13, b"Mandate"), (OU, 0x13, b"agent"), (CN, 0x13, sx)), "accept", ""),
        ("cx5_agent_cn_not_serial", "agent subject CN is not the certificate's serial",
         name((O, 0x0C, b"Mandate"), (OU, 0x0C, b"agent"), (CN, 0x0C, b"1")), "untrusted_path", "R2"),
        ("cx5_agent_missing_ou", "agent subject without the OU attribute",
         name((O, 0x0C, b"Mandate"), (CN, 0x0C, sx)), "untrusted_path", "R2"),
        ("cx5_agent_wrong_ou", "agent subject OU=trust-authority",
         name((O, 0x0C, b"Mandate"), (OU, 0x0C, b"trust-authority"), (CN, 0x0C, sx)), "untrusted_path", "R2"),
        ("cx5_agent_extra_attribute", "agent subject with a fourth attribute",
         name((O, 0x0C, b"Mandate"), (OU, 0x0C, b"agent"), (CN, 0x0C, sx), (CN, 0x0C, b"x")), "untrusted_path", "R2"),
        ("cx5_agent_wrong_order", "agent subject CN, OU, O",
         name((CN, 0x0C, sx), (OU, 0x0C, b"agent"), (O, 0x0C, b"Mandate")), "untrusted_path", "R2"),
        ("cx5_agent_multi_valued_rdn", "agent subject with O and OU in one RDN", two, "untrusted_path", "R2"),
        ("cx5_agent_ia5_string", "agent subject CN as IA5String", name((O, 0x0C, b"Mandate"), (OU, 0x0C, b"agent"), (CN, 0x16, sx)),
         "untrusted_path", "R2"),
    ]:
        add(vid, desc + " (re-signed)", [tbs_edit(runr, with_field(5, subject)), I], expected, rule)

    _BC, KU, SAN = "2.5.29.19", "2.5.29.15", "2.5.29.17"
    uri = f"{WORKLOAD}/run/{RUN_ID}".encode()

    def replace_ext(oid: str, value: bytes, critical: bool | None):
        return lambda exts: [make_ext(oid, value, critical) if ext_oid(e) == oid else e for e in exts]

    for vid, desc, edit in [
        ("cx2_san_uri_bad_scheme", "SAN URI whose scheme starts with a digit", replace_ext(SAN, enc(SEQ, enc(0x86, b"3" + uri[1:])), None)),
        ("cx2_san_uri_bad_escape", "SAN URI with an invalid percent escape", replace_ext(SAN, enc(SEQ, enc(0x86, uri + b"%zz")), None)),
        ("cx2_san_dns_not_ascii", "SAN with a non-ASCII DNS name next to the URI", replace_ext(SAN, enc(SEQ, enc(0x86, uri) + enc(0x82, b"\xe9x")), None)),
        ("cx2_san_ip_bad_length", "SAN with a 5-byte IP address next to the URI", replace_ext(SAN, enc(SEQ, enc(0x86, uri) + enc(0x87, b"\x0a\x00\x00\x01\x00")), None)),
        ("cx2_ku_bad_padding", "KeyUsage BIT STRING with a padding bit set", replace_ext(KU, bytes.fromhex("03020781"), True)),
        ("cx2_aki_fields_out_of_order", "AuthorityKeyIdentifier with [2] before [0]",
         lambda exts: [*exts, make_ext("2.5.29.35", enc(SEQ, enc(130, b"\x01") + enc(128, b"\x01" * 20)), None)]),
        ("cx2_ski_not_octet_string", "SubjectKeyIdentifier that is an INTEGER",
         lambda exts: [*exts, make_ext("2.5.29.14", enc(2, b"\x01"), None)]),
        ("cx2_extension_oid_under_2_999", "non-critical extension under the example arc 2.999 (reserved for Go's placeholders)",
         lambda exts: [*exts, make_ext("2.999.5", b"\x05\x00", None)]),
        ("cx2_extension_oid_not_minimal", "extension OID with a non-minimal arc",
         lambda exts: [*exts, T(SEQ, enc(OIDT, b"+\x80\x06\x01") + enc(derlite.OCTET_STRING, b"\x05\x00"))]),
    ]:
        add(vid, desc + " (re-signed)", [ext_edit(runr, edit), I], "malformed", "R1")

    tbs, alg, sig = derlite.split_certificate(runr)
    add("cx2_data_after_signature", "a NULL after the signature inside the Certificate SEQUENCE",
        [enc(SEQ, tbs.encode() + alg.encode() + sig.encode() + b"\x05\x00"), I], "malformed", "R1")
    add("cx2_tbs_unknown_field", "a [4] field after the extensions in the TBSCertificate (re-signed)",
        [tbs_edit(runr, lambda fs: [*fs, T(164, enc(5, b""))]), I], "malformed", "R1")


def _fixed_rsa_public() -> rsa.RSAPublicKey:
    """A fixed 2048-bit RSA public key. Only the public half is needed, and the vector only has to
    show that a non-EC key is refused, so the modulus is a reproducible odd 2048-bit number."""
    blocks = b"".join(hashlib.sha512(f"mandate-delegation-rsa/{i}".encode()).digest() for i in range(4))
    n = int.from_bytes(blocks, "big") | (1 << 2047) | 1
    return rsa.RSAPublicNumbers(65537, n).public_key()


def _tamper(d: bytes) -> bytes:
    """Change one claims byte after signing; length and structure stay the same."""
    i = d.index(b'"sub":"') + len(b'"sub":"')
    return d[:i] + bytes([d[i] ^ 0x01]) + d[i + 1:]


def main() -> None:
    data = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {len(data['vectors'])} vectors to {OUT}")


if __name__ == "__main__":
    main()
