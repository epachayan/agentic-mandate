"""Reference verifier for Mandate delegation certificates (contracts/delegation.md section 6).

Readable on purpose: one function per rule, run in order, first failure wins. It is the oracle that
humans read and that the golden vectors are checked against; services have their own verifiers
held to the same vectors.

    result = verify(header, bundle_pem, now, revocation, peer_spiffe_id, token_sub, request)
    result.ok, result.reason, result.claims

`disabled` (a set of rule ids such as {"R4"}) skips rules; it exists only for the mutation check.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

try:
    from . import derlite
except ImportError:  # run as a script from contracts/tools
    import derlite  # type: ignore[no-redef]

CLAIMS_OID = "2.25.319905057644264469046240087723214167632"
ECDSA_SHA256 = "1.2.840.10045.4.3.2"
LEEWAY = 30
MAX_HEADER = 8192
MAX_ENTRY_DER = 2048

OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_SAN = "2.5.29.17"
KU_DIGITAL_SIGNATURE = bytes.fromhex("03020780")  # KeyUsage BIT STRING with only digitalSignature
KU_CA = bytes.fromhex("03020106")  # KeyUsage BIT STRING with exactly keyCertSign and cRLSign (intermediate)
OID_O, OID_OU, OID_CN = "2.5.4.10", "2.5.4.11", "2.5.4.3"
KNOWN_CRITICAL = {OID_BASIC_CONSTRAINTS, OID_KEY_USAGE, OID_SAN, CLAIMS_OID}

SCOPES = {"mail:read", "approvals:request", "notify:send", "payees:read", "payments:initiate"}
RUN_KEYS = {"v", "kind", "sub", "workload", "run_id", "scopes", "jti"}
MONEY_KEYS = {"currency", "max_amount_minor"}
PAYMENT_KEYS = RUN_KEYS | MONEY_KEYS | {"payee_id", "parent_serial"}

_SPIFFE = re.compile(r"spiffe://[a-z0-9.\-]+(/[A-Za-z0-9._\-]+)+")
_RUN_ID = re.compile(r"[A-Za-z0-9_\-]{1,128}")
_SERIAL = re.compile(r"[1-9a-f][0-9a-f]{0,31}")
_CURRENCY = re.compile(r"[A-Z]{3}")
_PRINTABLE = re.compile(r"[\x20-\x7e]{1,2048}")
_PAY_SUFFIX = re.compile(r"/pay/([1-9][0-9]{0,2})")


@dataclass
class Result:
    ok: bool
    reason: str = "accept"
    rule: str = ""
    claims: dict = field(default_factory=dict)


class Reject(Exception):
    def __init__(self, rule: str, reason: str) -> None:
        super().__init__(f"{rule} {reason}")
        self.rule, self.reason = rule, reason


@dataclass
class Ctx:
    header: str
    bundle: list[x509.Certificate]
    now: int
    revocation: dict
    max_staleness: int
    peer: str
    token_sub: str
    request: dict
    ders: list[bytes] = field(default_factory=list)
    certs: list[x509.Certificate] = field(default_factory=list)
    claims: list[dict] = field(default_factory=list)  # parallel to agent certs

    @property
    def leaf(self) -> x509.Certificate:
        return self.certs[0]

    @property
    def parent(self) -> x509.Certificate | None:
        return self.certs[1] if len(self.certs) == 3 else None

    @property
    def intermediate(self) -> x509.Certificate:
        return self.certs[-1]

    @property
    def agents(self) -> list[x509.Certificate]:
        return self.certs[:-1]


def serial_hex(cert: x509.Certificate) -> str:
    return format(cert.serial_number, "x")


def _ts(dt: datetime) -> int:
    return int(dt.replace(tzinfo=UTC).timestamp()) if dt.tzinfo is None else int(dt.timestamp())


def parse_header(header: str) -> list[str] | None:
    """The header is a JSON array of base64url DER strings (OVERRIDES 9c): no outer encoding."""
    try:
        v = json.loads(header)
    except ValueError:
        return None
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        return None
    return v


def encode_header(ders: list[bytes]) -> str:
    return json.dumps([base64.urlsafe_b64encode(d).rstrip(b"=").decode() for d in ders], separators=(",", ":"))


def _b64url(s: str) -> bytes:
    if not s or not re.fullmatch(r"[A-Za-z0-9_\-]+", s) or len(s) % 4 == 1:
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# ---- rules ------------------------------------------------------------------------------------

def r1_parse(c: Ctx, enabled: bool) -> None:
    def fail() -> None:
        if enabled:
            raise Reject("R1", "malformed")

    if len(c.header.encode()) > MAX_HEADER:
        fail()
    entries = parse_header(c.header)
    if entries is None:
        raise Reject("R1", "malformed")  # not a JSON array of strings: nothing below can run
    if not 2 <= len(entries) <= 3:
        fail()
    for e in entries:
        try:
            der = _b64url(e)
        except (ValueError, binascii.Error):
            fail()
            der = b""
        if len(der) > MAX_ENTRY_DER:
            fail()
        try:
            oids = [o for o, _, _ in derlite.extensions(der)]
            if len(oids) != len(set(oids)):
                fail()
            cert = x509.load_der_x509_certificate(der)
            if cert.version != x509.Version.v3 or not strict_extensions(der) or not same_algorithms(der) or not key_parses(cert) or not names_parse(cert):
                fail()
            _ = cert.extensions  # every extension the library knows must parse (CXR-22)
        except (derlite.DerError, ValueError, x509.InvalidVersion):
            fail()
            continue
        c.ders.append(der)
        c.certs.append(cert)
    if len(set(c.ders)) != len(c.ders):
        fail()
    if len(c.certs) < 2:
        raise Reject("R1", "malformed")  # nothing below can run without at least leaf + intermediate
    last = c.certs[-1]
    if any(_issuer(x) != _subject(last) for x in c.certs[:-1]):
        fail()


def r2_path(c: Ctx, enabled: bool) -> None:
    if not enabled:
        return
    roots = [b for b in c.bundle if _is_ca(b) and _issuer(b) == _subject(b)]
    inters = [b for b in c.bundle if _is_ca(b) and _issuer(b) != _subject(b)]
    pinned = [b for b in inters if b.public_bytes(_DER) == c.ders[-1]]
    if len(roots) != 1 or not pinned:
        raise Reject("R2", "untrusted_path")
    inter = pinned[0]
    bc = inter.extensions.get_extension_for_class(x509.BasicConstraints).value
    if not bc.ca or bc.path_length != 0 or _issuer(inter) != _subject(roots[0]):
        raise Reject("R2", "untrusted_path")
    iku = {o: (crit, v) for o, crit, v in derlite.extensions(inter.public_bytes(_DER))}.get(OID_KEY_USAGE)
    if iku is None or not iku[0] or iku[1] != KU_CA:  # CX-5: intermediate profile (contract section 2)
        raise Reject("R2", "untrusted_path")
    for a in c.agents:
        if _issuer(a) != _subject(inter):
            raise Reject("R2", "untrusted_path")
        try:
            abc = a.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            raise Reject("R2", "untrusted_path") from None
        if abc.ca:
            raise Reject("R2", "untrusted_path")
        exts = {o: (crit, v) for o, crit, v in derlite.extensions(a.public_bytes(_DER))}
        bc_crit, _ = exts[OID_BASIC_CONSTRAINTS]
        ku = exts.get(OID_KEY_USAGE)  # CXR-15: agent profile (contract section 2)
        if not bc_crit or ku is None or not ku[0] or ku[1] != KU_DIGITAL_SIGNATURE:
            raise Reject("R2", "untrusted_path")
        if not agent_subject(a):
            raise Reject("R2", "untrusted_path")


def agent_subject(cert: x509.Certificate) -> bool:
    """CX-5: subject exactly O=Mandate, OU=agent, CN=<serial_hex>, one attribute per RDN, each a
    PrintableString or UTF8String (contract section 2). R1 has already checked the Name's syntax."""
    want = [(OID_O, b"Mandate"), (OID_OU, b"agent"), (OID_CN, serial_hex(cert).encode())]
    rdns = derlite.children(derlite.read_exactly_one(_subject(cert)).value)
    if len(rdns) != len(want):
        return False
    for rdn, (oid, value) in zip(rdns, want, strict=False):
        atvs = derlite.children(rdn.value)
        if len(atvs) != 1:
            return False
        typ, val = derlite.children(atvs[0].value)
        if derlite.decode_oid(typ.value) != oid or val.tag not in (0x13, 0x0C) or val.value != value:
            return False
    return True


def r3_validity(c: Ctx, enabled: bool) -> None:
    if not enabled:
        return
    for x in c.certs:
        if c.now + LEEWAY < _ts(x.not_valid_before_utc):
            raise Reject("R3", "not_yet_valid")
        if c.now - LEEWAY > _ts(x.not_valid_after_utc):
            raise Reject("R3", "expired")


def r4_signatures(c: Ctx, enabled: bool) -> None:
    if not enabled:
        return
    root = next(b for b in c.bundle if _is_ca(b) and _issuer(b) == _subject(b))
    pairs = [(a, c.intermediate) for a in c.agents] + [(c.intermediate, root)]
    for cert, issuer in pairs:
        if cert.signature_algorithm_oid.dotted_string != ECDSA_SHA256:
            raise Reject("R4", "bad_signature")
        try:
            pub = cert.public_key()
        except (ValueError, UnsupportedAlgorithm):  # a key of an unknown algorithm (R1 let it through)
            raise Reject("R4", "bad_signature") from None
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
            raise Reject("R4", "bad_signature")
        ipub = issuer.public_key()
        if not isinstance(ipub, ec.EllipticCurvePublicKey):
            raise Reject("R4", "bad_signature")
        try:
            ipub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise Reject("R4", "bad_signature") from None


def r5_san(c: Ctx, enabled: bool) -> None:
    if not enabled:
        return
    for a in c.agents:
        try:
            names = list(a.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
        except x509.ExtensionNotFound:
            raise Reject("R5", "bad_san") from None
        if len(names) != 1 or not isinstance(names[0], x509.UniformResourceIdentifier) or not valid_spiffe(names[0].value):
            raise Reject("R5", "bad_san")


def r6_claims(c: Ctx, enabled: bool) -> None:
    c.claims = []
    for a in c.agents:
        ext = [(o, crit, v) for o, crit, v in derlite.extensions(a.public_bytes(_DER))]
        mine = [(crit, v) for o, crit, v in ext if o == CLAIMS_OID]
        unknown_critical = [o for o, crit, _ in ext if crit and o not in KNOWN_CRITICAL]
        claims: dict | None = None
        if len(mine) == 1:
            try:
                inner = derlite.read_exactly_one(mine[0][1])
                if inner.tag == derlite.OCTET_STRING:
                    claims = parse_claims(inner.value, serial_hex(a))
            except derlite.DerError:
                claims = None
        if enabled and (len(mine) != 1 or not mine[0][0] or claims is None or unknown_critical):
            raise Reject("R6", "bad_extension")
        c.claims.append(claims or {})


def r7_lineage(c: Ctx, enabled: bool) -> None:
    if not enabled:
        return
    leaf, san = c.claims[0], _san(c.leaf)
    if leaf.get("kind") == "run":
        if c.parent is not None or san != f"{leaf['workload']}/run/{leaf['run_id']}":
            raise Reject("R7", "lineage_invalid")
        return
    if c.parent is None:
        raise Reject("R7", "lineage_invalid")
    parent, psan = c.claims[1], _san(c.parent)
    if parent.get("kind") != "run" or leaf.get("parent_serial") != serial_hex(c.parent):
        raise Reject("R7", "lineage_invalid")
    if any(leaf.get(k) != parent.get(k) for k in ("workload", "sub", "run_id")):
        raise Reject("R7", "lineage_invalid")
    if psan != f"{parent['workload']}/run/{parent['run_id']}":  # CXR-08: OVERRIDES 9d for the parent too
        raise Reject("R7", "lineage_invalid")
    if not san.startswith(psan) or not _PAY_SUFFIX.fullmatch(san[len(psan):]):
        raise Reject("R7", "lineage_invalid")


def r8_narrowing(c: Ctx, enabled: bool) -> None:
    if not enabled or c.parent is None:
        return
    leaf, parent = c.claims[0], c.claims[1]
    if not set(leaf.get("scopes", [])) <= set(parent.get("scopes", [])):
        raise Reject("R8", "scope_widening")
    if c.leaf.not_valid_after_utc > c.parent.not_valid_after_utc:
        raise Reject("R8", "ttl_exceeds_parent")
    if leaf.get("max_amount_minor", 0) > parent.get("max_amount_minor", 0):
        raise Reject("R8", "ceiling_exceeds_parent")
    if leaf.get("currency") != parent.get("currency"):
        raise Reject("R8", "currency_mismatch_parent")


def r9_revocation(c: Ctx, enabled: bool) -> None:
    if not enabled:
        return
    issued_at = int(c.revocation.get("issued_at", 0))
    if c.now - issued_at > c.max_staleness or issued_at - c.now > LEEWAY:  # CXR-05: not from the future
        raise Reject("R9", "revocation_stale")
    revoked = set(c.revocation.get("serials", []))
    if any(serial_hex(x) in revoked for x in c.certs):
        raise Reject("R9", "revoked")


def r10_binding(c: Ctx, enabled: bool) -> None:
    if not enabled:
        return
    if c.claims[0].get("workload") != c.peer:
        raise Reject("R10", "peer_mismatch")
    if c.claims[0].get("sub") != c.token_sub:
        raise Reject("R10", "sub_mismatch")


def r11_authorization(c: Ctx, enabled: bool) -> None:
    if not enabled:
        return
    leaf, req = c.claims[0], c.request
    if req.get("scope") not in leaf.get("scopes", []):
        raise Reject("R11", "scope_missing")
    pay = req.get("payment")
    if pay is None:
        return
    if leaf.get("kind") != "payment":
        raise Reject("R11", "kind_mismatch")
    if pay.get("payee_id") != leaf.get("payee_id"):
        raise Reject("R11", "payee_mismatch")
    if pay.get("currency") != leaf.get("currency"):
        raise Reject("R11", "currency_mismatch")
    if not isinstance(pay.get("amount_minor"), int) or pay["amount_minor"] > leaf.get("max_amount_minor", 0):
        raise Reject("R11", "amount_exceeds")


RULES = [("R1", r1_parse), ("R2", r2_path), ("R3", r3_validity), ("R4", r4_signatures), ("R5", r5_san),
         ("R6", r6_claims), ("R7", r7_lineage), ("R8", r8_narrowing), ("R9", r9_revocation),
         ("R10", r10_binding), ("R11", r11_authorization)]


def verify(header: str, bundle_pem: str, now: int, revocation: dict, peer_spiffe_id: str, token_sub: str,
           request: dict, *, max_staleness: int = 30, disabled: frozenset[str] | set[str] = frozenset()) -> Result:
    c = Ctx(header, x509.load_pem_x509_certificates(bundle_pem.encode()), now, revocation, max_staleness,
            peer_spiffe_id, token_sub, request)
    try:
        for rid, rule in RULES:
            rule(c, rid not in disabled)
    except Reject as r:
        return Result(False, r.reason, r.rule)
    return Result(True, claims=c.claims[0])


# ---- helpers ----------------------------------------------------------------------------------

_DER = __import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.DER


OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_RSA = "1.2.840.113549.1.1.1"


def key_parses(cert: x509.Certificate) -> bool:
    """R1 (CX-2 differential test): a key of a known algorithm must parse. An EC key is an uncompressed
    point on a supported named curve; a key of an unknown algorithm is left to R4 (bad_signature)."""
    fields = derlite.tbs_fields(derlite.read_exactly_one(cert.tbs_certificate_bytes))
    i = 1 if fields[0].tag == 0xA0 else 0
    spki = derlite.children(fields[i + 5].value)
    alg = derlite.decode_oid(derlite.children(spki[0].value)[0].value)
    if alg not in (OID_EC_PUBLIC_KEY, OID_RSA):
        return True
    if alg == OID_EC_PUBLIC_KEY and spki[1].value[1:2] != b"\x04":  # BIT STRING: unused-bits octet, then the point
        return False
    try:
        cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return False
    return True


_PRINTABLE_STRING = re.compile(rb"[A-Za-z0-9 '()+,\-./:=?*&]*")
_URI_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*")


def _strict_string(tag: int, value: bytes) -> bool:
    """The X.509 string types accepted in Names, with the checks Go's parser applies."""
    if tag == 0x14:  # T61String
        return True
    if tag == 0x13:  # PrintableString
        return _PRINTABLE_STRING.fullmatch(value) is not None
    if tag == 0x0C:  # UTF8String
        try:
            value.decode("utf-8")
        except UnicodeDecodeError:
            return False
        return True
    if tag == 0x1E:  # BMPString: UCS-2 without surrogates or noncharacters (a trailing 0000 is a terminator)
        if len(value) % 2:
            return False
        if value[-2:] == b"\x00\x00":
            value = value[:-2]
        points = [value[i] << 8 | value[i + 1] for i in range(0, len(value), 2)]
        return not any(p in (0xFFFE, 0xFFFF) or 0xFDD0 <= p <= 0xFDEF or 0xD800 <= p <= 0xDFFF for p in points)
    if tag == 0x16:  # IA5String
        return all(b < 0x80 for b in value)
    if tag == 0x12:  # NumericString
        return all(b == 0x20 or 0x30 <= b <= 0x39 for b in value)
    if tag == derlite.BOOLEAN:
        return value in (b"\x00", b"\xff")
    if tag == 0x02:  # INTEGER that fits int64, minimal
        return 1 <= len(value) <= 8 and not (len(value) > 1 and ((value[0] == 0 and value[1] < 0x80) or (value[0] == 0xFF and value[1] >= 0x80)))
    if tag == derlite.BIT_STRING:
        return _strict_bit_string(derlite.TLV(tag, value))
    if tag == derlite.OID:
        derlite.decode_oid(value)  # raises when malformed
    return True  # any other element is kept as raw data, as Go does


def strict_name(name: derlite.TLV) -> bool:
    """Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value string } (CX-2: R1 parses Names)."""
    if name.tag != derlite.SEQUENCE:
        return False
    for rdn in derlite.children(name.value):
        if rdn.tag != 0x31:
            return False
        for atv in derlite.children(rdn.value):
            parts = derlite.children(atv.value) if atv.tag == derlite.SEQUENCE else []
            if len(parts) != 2 or parts[0].tag != derlite.OID or not _strict_string(parts[1].tag, parts[1].value):
                return False
            derlite.decode_oid(parts[0].value)
    return True


def uri_parses(uri: bytes) -> bool:
    """The URI syntax checks Go's url.Parse applies to a SAN URI: ASCII, no control characters, valid
    percent escapes, and a valid scheme when a colon precedes the first slash."""
    if any(b >= 0x80 or b < 0x20 or b == 0x7F for b in uri):
        return False
    s = uri.decode("ascii")
    i = 0
    while (i := s.find("%", i)) >= 0:
        if not re.fullmatch(r"[0-9A-Fa-f]{2}", s[i + 1:i + 3]):
            return False
        i += 3
    colon = s.find(":")
    stop = min([p for p in (s.find("/"), s.find("?"), s.find("#")) if p >= 0], default=len(s))
    return not (0 <= colon < stop) or (colon > 0 and _URI_SCHEME.fullmatch(s[:colon]) is not None)


def _strict_bit_string(t: derlite.TLV) -> bool:
    return t.tag == derlite.BIT_STRING and len(t.value) >= 1 and t.value[0] <= 7 and (
        len(t.value) > 1 or t.value[0] == 0) and (len(t.value) == 1 or t.value[-1] & ((1 << t.value[0]) - 1) == 0)


def strict_values(oid: str, value: derlite.TLV) -> bool:
    """Value syntax of the profile extensions beyond one DER value (CX-2, Go's parser as reference)."""
    if oid == OID_SAN:
        if value.tag != derlite.SEQUENCE:
            return False
        for gn in derlite.children(value.value):
            if gn.tag in (0x81, 0x82) and any(b >= 0x80 for b in gn.value):
                return False
            if gn.tag == 0x86 and not uri_parses(gn.value):
                return False
            if gn.tag == 0x87 and len(gn.value) not in (4, 16):
                return False
    elif oid == OID_KEY_USAGE:
        return _strict_bit_string(value)
    elif oid == "2.5.29.14":
        return value.tag == derlite.OCTET_STRING
    elif oid == "2.5.29.35":
        if value.tag != derlite.SEQUENCE:
            return False
        tags = [x.tag for x in derlite.children(value.value)]
        return tags == sorted(set(tags)) and set(tags) <= {0x80, 0xA1, 0x82}
    return True


def same_algorithms(der: bytes) -> bool:
    """TBSCertificate.signature equals the outer signatureAlgorithm byte for byte (CXR-13)."""
    tbs, alg, _ = derlite.split_certificate(der)
    fields = derlite.tbs_fields(tbs)
    inner = fields[2] if fields and fields[0].tag == 0xA0 else fields[1]
    return inner.encode() == alg.encode()


def _names(cert: x509.Certificate) -> tuple[bytes, bytes]:
    """The encoded issuer and subject Names from the TBSCertificate (CXR-25: compared as bytes)."""
    fields = derlite.tbs_fields(derlite.read_exactly_one(cert.tbs_certificate_bytes))
    i = 1 if fields[0].tag == 0xA0 else 0  # skip the [0] version
    return fields[i + 2].encode(), fields[i + 4].encode()


def _issuer(cert: x509.Certificate) -> bytes:
    return _names(cert)[0]


def _subject(cert: x509.Certificate) -> bytes:
    return _names(cert)[1]


PROFILE_EXTENSIONS = {OID_BASIC_CONSTRAINTS, OID_KEY_USAGE, OID_SAN, "2.5.29.14", "2.5.29.35"}  # + SKI, AKI


def strict_extensions(der: bytes) -> bool:
    """R1 DER strictness for extensions (CXR-22): no encoded DEFAULT (critical FALSE, cA FALSE), each
    profile extension value is exactly one DER value, and a pathLenConstraint only with cA TRUE."""
    tbs, _, _ = derlite.split_certificate(der)
    for f in derlite.tbs_fields(tbs):
        if f.tag != derlite.CTX3:
            continue
        for ext in derlite.children(derlite.read_exactly_one(f.value).value):
            parts = derlite.children(ext.value)
            if len(parts) == 3 and (parts[1].tag != derlite.BOOLEAN or parts[1].value != b"\xff"):
                return False
            if parts[-1].tag != derlite.OCTET_STRING:
                return False
            oid = derlite.decode_oid(parts[0].value)
            if oid == "2.999" or oid.startswith("2.999."):  # the example arc, reserved for Go's placeholders
                return False
            if oid not in PROFILE_EXTENSIONS:
                continue
            value = derlite.read_exactly_one(parts[-1].value)  # raises on trailing data
            if not strict_values(oid, value):
                return False
            if oid == OID_BASIC_CONSTRAINTS:
                bc = derlite.children(value.value)
                ca = bool(bc) and bc[0].tag == derlite.BOOLEAN
                if ca and bc[0].value != b"\xff":
                    return False
                if any(x.tag == 0x02 for x in bc) and not ca:
                    return False
    return True


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _san(cert: x509.Certificate) -> str:
    return cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value[0].value


def valid_spiffe(uri: str) -> bool:
    if len(uri) > 2048 or not _SPIFFE.fullmatch(uri):
        return False
    return all(seg not in (".", "..") for seg in uri[len("spiffe://"):].split("/")[1:])


def canonical(claims: dict) -> bytes:
    return json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def parse_claims(raw: bytes, own_serial: str) -> dict | None:
    """Strict claims parse per contracts section 4; None when anything is off."""
    def no_dupes(pairs: list[tuple[str, Any]]) -> dict:
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate key")
        return dict(pairs)

    try:
        text = raw.decode("ascii")
        c = json.loads(text, object_pairs_hook=no_dupes, parse_float=_no_float, parse_constant=_no_float)
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(c, dict) or canonical(c) != raw:
        return None
    kind = c.get("kind")
    scopes = c.get("scopes")
    if c.get("v") != 1 or type(c.get("v")) is not int or kind not in ("run", "payment"):
        return None
    if not isinstance(scopes, list) or not scopes or not all(isinstance(s, str) for s in scopes):  # CXR-24: before set()
        return None
    if scopes != sorted(set(scopes)) or not all(s in SCOPES for s in scopes):
        return None
    money = "payments:initiate" in scopes
    want = PAYMENT_KEYS if kind == "payment" else (RUN_KEYS | MONEY_KEYS if money else RUN_KEYS)
    if set(c) != want:
        return None
    if kind == "payment" and scopes != ["payments:initiate"]:
        return None
    for k in ("sub", "workload", "run_id", "jti") + (("currency", "payee_id", "parent_serial") if kind == "payment" else ()):
        if not isinstance(c.get(k), str) or not _PRINTABLE.fullmatch(c[k]):
            return None
    if not valid_spiffe(c["workload"]) or not _RUN_ID.fullmatch(c["run_id"]) or c["jti"] != own_serial:
        return None
    if "currency" in c and (not isinstance(c["currency"], str) or not _CURRENCY.fullmatch(c["currency"])):
        return None
    if "max_amount_minor" in c:
        m = c["max_amount_minor"]
        if type(m) is not int or not 1 <= m <= 10**15:
            return None
    if kind == "payment" and not _SERIAL.fullmatch(c["parent_serial"]):
        return None
    return c


def _no_float(_: str) -> Any:
    raise ValueError("floats and constants are not allowed")


def names_parse(cert: x509.Certificate) -> bool:
    """R1: the issuer and subject Names parse strictly (CX-2)."""
    fields = derlite.tbs_fields(derlite.read_exactly_one(cert.tbs_certificate_bytes))
    i = 1 if fields[0].tag == 0xA0 else 0
    return strict_name(fields[i + 2]) and strict_name(fields[i + 4])
