"""Verify a payment's evidence bundle offline (contracts/evidence.md).

    python tools/mandate-verify/mandate_verify.py bundle.json --trust-bundle bundle.pem \
        --gateway-jwks gateway-jwks.json --bank-jwks bank-jwks.json --trust-jwks trust-jwks.json \
        [--aspsp-jwks the-banks-own-jwks.json --aspsp-iss the-banks-issuer]

    python tools/mandate-verify/mandate_verify.py consistency old-checkpoint.jws new-checkpoint.jws \
        proof.json --trust-jwks trust-jwks.json

The first form checks an evidence bundle (version 1 to 4). The second checks that the trust
authority's audit log behind a newer signed tree head extends the one behind an older head
(GET /v1/audit/consistency): that is how a monitor detects a rewritten log.

A bundle can verify although nobody knows yet whether the money moved (receipt status "unresolved",
ADR D35); that is printed as a `note`, never as paid or unpaid.

After the checks, one answer per dispute question is printed: settled, contradicted or cannot be
determined (verdicts.py, ADR D38). The answers never change the exit code. `--format json` prints the
checks and the answers as one JSON document.

Exit 0 only if every check passes; otherwise each failure is printed as `FAIL <type>: <detail>`.
Python standard library plus `cryptography`. The certificate rules are the repository's reference
verifier (contracts/tools/delegation_ref.py), the same code the golden vectors are checked with.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "contracts" / "tools"))
import bank_response
import decision_evidence
import verdicts
from decision_canonical import loads as decision_loads

import delegation_ref

LEEWAY = 30
GATEWAY_ISS = "https://gateway.mandate.internal"
BANK_ISS = "https://bank-agent.mandate.internal"
TRUST_ISS = "https://trust-authority.mandate.internal"
INTENT_MEMBERS = ("amount", "currency", "mandate_id", "payee_id", "reference", "subject")
# Audit actions that issue a certificate (contracts/evidence.md, issuance_not_logged).
ISSUANCE_ACTIONS = frozenset({"issue", "renew"})
ENTRY_FIELDS = ("seq", "at", "action", "outcome", "workload", "client_id", "sub", "run_id", "serial", "detail", "prev_hash", "entry_hash")


@dataclass
class Report:
    failures: list[tuple[str, str]] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # what the evidence leaves open; not a failure
    facts: verdicts.Facts = field(default_factory=verdicts.Facts)
    answers: list[verdicts.Answer] = field(default_factory=list)  # one per dispute question (ADR D38)

    def fail(self, kind: str, detail: str) -> None:
        self.failures.append((kind, detail))

    def ok(self, what: str) -> None:
        self.passed.append(what)

    def kinds(self) -> set[str]:
        return {k for k, _ in self.failures}


# ---- encodings ---------------------------------------------------------------------------------

def b64d(s: str) -> bytes:
    if not isinstance(s, str) or "=" in s:
        raise ValueError("not base64url without padding")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _jcs_quote(s: str) -> str:
    """The intent canonicalization's string form (contracts/canonical-intent.md)."""
    esc = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    return '"' + "".join(esc.get(c) or (f"\\u{ord(c):04x}" if ord(c) < 0x20 else c) for c in s) + '"'


def intent_hash(intent: dict[str, str]) -> str:
    canon = "{" + ",".join(f"{_jcs_quote(k)}:{_jcs_quote(intent[k])}" for k in sorted(intent)) + "}"
    return b64e(hashlib.sha256(canon.encode("utf-8")).digest())


def _go_quote(s: str) -> str:
    """encoding/json's string form (Go 1.22+), as the trust authority hashes audit entries."""
    out = ['"']
    for c in s:
        if c == '"':
            out.append('\\"')
        elif c == "\\":
            out.append("\\\\")
        elif c in "\n\r\t\b\f":
            out.append({"\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f"}[c])
        elif ord(c) < 0x20 or c in "<>&\u2028\u2029":
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(c)
    out.append('"')
    return "".join(out)


def entry_canonical(e: dict) -> bytes:
    """delegation.md section 9: the entry without its hash fields, keys sorted, detail last."""
    flat = {k: (str(e["seq"]) if k == "seq" else e[k]) for k in ("seq", "at", "action", "outcome", "workload", "client_id", "sub", "run_id", "serial")}
    body = "".join(f"{_go_quote(k)}:{_go_quote(flat[k])}," for k in sorted(flat))
    detail = ",".join(f"{_go_quote(k)}:{_go_quote(e['detail'][k])}" for k in sorted(e["detail"]))
    return ("{" + body + '"detail":{' + detail + "}}").encode("utf-8")


def entry_hash(prev: bytes, e: dict) -> bytes:
    return hashlib.sha256(prev + entry_canonical(e)).digest()


# ---- Merkle tree (delegation.md section 9, RFC 9162 section 2.1) --------------------------------

PROOF_MARGIN = 60  # evidence version 2: the segment runs past accepted_at + this many seconds


def leaf_hash(entry_hash_bytes: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry_hash_bytes).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_inclusion(index: int, size: int, leaf: bytes, path: list[bytes], root: bytes) -> bool:
    """RFC 9162 2.1.3.2."""
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(first: int, second: int, root1: bytes, root2: bytes, proof: list[bytes]) -> bool:
    """RFC 9162 2.1.4.2."""
    if not 1 <= first <= second:
        return False
    if first == second:
        return not proof and root1 == root2
    if not proof:
        return False
    if first & (first - 1) == 0:
        proof = [root1, *proof]
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == root1 and sr == root2


def _int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def tree_head(token: Any, trust_keys: dict, trust_iss: str) -> dict:
    """A signed tree head: a checkpoint with tree_size (equal to count) and root_hash."""
    cp = verify_jws(token, trust_keys, "mandate-checkpoint+jwt")
    if cp.get("iss") != trust_iss:
        raise JWSError(f"iss {cp.get('iss')!r}")
    if not _int(cp.get("tree_size")) or cp.get("tree_size") != cp.get("count") or not isinstance(cp.get("root_hash"), str):
        raise JWSError("not a signed tree head (tree_size and root_hash)")
    try:
        b64d(cp["root_hash"])
    except ValueError as e:
        raise JWSError(f"root_hash: {e}") from None
    return cp


# ---- JWS ---------------------------------------------------------------------------------------

def load_jwks(path: str) -> dict[str, ec.EllipticCurvePublicKey]:
    return load_jwks_obj(json.loads(Path(path).read_text(encoding="utf-8")))


def load_jwks_obj(doc: dict) -> dict[str, ec.EllipticCurvePublicKey]:
    keys = {}
    for k in doc.get("keys", []):
        if k.get("kty") == "EC" and k.get("crv") == "P-256":
            x, y = b64d(k["x"]), b64d(k["y"])
            keys[k.get("kid", "")] = ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    return keys


class JWSError(Exception):
    pass


def verify_jws(token: Any, keys: dict[str, ec.EllipticCurvePublicKey], typ: str) -> dict:
    """ES256 compact JWS with the given typ; returns the payload."""
    if not isinstance(token, str) or token.count(".") != 2:
        raise JWSError("not a compact JWS")
    h64, p64, s64 = token.split(".")
    try:
        head, payload, sig = json.loads(b64d(h64)), json.loads(b64d(p64)), b64d(s64)
    except (ValueError, json.JSONDecodeError) as e:
        raise JWSError(f"undecodable: {e}") from e
    if not isinstance(head, dict) or head.get("alg") != "ES256" or head.get("typ") != typ:
        raise JWSError(f"alg or typ (want ES256 {typ})")
    key = keys.get(head.get("kid", ""))
    if key is None:
        raise JWSError(f"unknown kid {head.get('kid')!r}")
    if len(sig) != 64:
        raise JWSError("signature is not 64 bytes")
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        key.verify(der, f"{h64}.{p64}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as e:
        raise JWSError("bad signature") from e
    if not isinstance(payload, dict):
        raise JWSError("payload is not an object")
    return payload


# ---- the checks --------------------------------------------------------------------------------

def _shape(b: Any) -> str | None:
    if not isinstance(b, dict) or b.get("version") not in (1, 2, 3, 4) or isinstance(b.get("version"), bool):
        return "not a version 1, 2, 3 or 4 bundle"
    for k, t in (("payment_id", str), ("intent", dict), ("accepted_at", int), ("peer_spiffe_id", str), ("delegation", str),
                 ("receipt", str), ("audit", dict)):
        if not isinstance(b.get(k), t) or isinstance(b.get(k), bool):
            return f"{k} missing or not a {t.__name__}"
    if b.get("approval_assertion") is not None and not isinstance(b["approval_assertion"], str):
        return "approval_assertion must be a string or null"
    if sorted(b["intent"]) != sorted(INTENT_MEMBERS) or not all(isinstance(v, str) for v in b["intent"].values()):
        return "intent must have exactly the six string members"
    try:
        json.dumps(b, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        return "text that is not valid Unicode, or nested too deeply"
    try:
        amount_minor(b["intent"]["amount"])
    except (ValueError, OverflowError):
        return "intent amount is not readable as minor units"
    answer = b.get("bank_response")
    if b["version"] >= 4 and (not isinstance(answer, dict) or set(answer) != {"body", "signature"} or not all(isinstance(v, str) for v in answer.values())):
        return "a version 4 bundle needs bank_response {body, signature}"
    if b["version"] < 4 and "bank_response" in b:
        return "bank_response needs version 4"
    a = b["audit"]
    if not isinstance(a.get("entries"), list) or not a["entries"] or not isinstance(a.get("checkpoint"), str):
        return "audit needs entries and a checkpoint"
    for e in a["entries"]:
        if not isinstance(e, dict) or set(e) != set(ENTRY_FIELDS) or not isinstance(e["seq"], int) or not isinstance(e["detail"], dict) \
                or not all(isinstance(e[k], str) for k in ENTRY_FIELDS if k not in ("seq", "detail")) \
                or not all(isinstance(v, str) for v in e["detail"].values()):
            return "an audit entry has the wrong fields or types"
    if b["version"] >= 2:
        inc = a.get("inclusion")
        if not isinstance(inc, dict) or set(inc) != {"leaf_index", "tree_size", "path"} or not _int(inc["leaf_index"]) \
                or not _int(inc["tree_size"]) or not isinstance(inc["path"], list) or not all(isinstance(p, str) for p in inc["path"]):
            return "a version 2 audit needs inclusion {leaf_index, tree_size, path}"
    return None


def amount_minor(amount: str) -> int:
    whole, _, frac = amount.partition(".")
    return int(whole) * 100 + int(frac)


def chain_serials(header: str) -> list[str]:
    """leaf, [parent,] intermediate serials of a Mandate-Delegation value (empty if unparseable)."""
    try:
        return [delegation_ref.serial_hex(x509.load_der_x509_certificate(b64d(e))) for e in json.loads(header)]
    except (ValueError, TypeError, json.JSONDecodeError):
        return []


def verify(bundle: Any, trust_bundle_pem: str, gateway_keys: dict, bank_keys: dict, trust_keys: dict, *,
           gateway_iss: str = GATEWAY_ISS, bank_iss: str = BANK_ISS, trust_iss: str = TRUST_ISS,
           aspsp_keys: dict | None = None, aspsp_iss: str | None = None) -> Report:
    """Every check, then the answers that follow from what the checks established. bank_keys are the bank
    agent's (receipts); aspsp_keys are the external bank's own (bank_response, version 4)."""
    rep = _check(bundle, trust_bundle_pem, gateway_keys, bank_keys, trust_keys, gateway_iss, bank_iss, trust_iss, aspsp_keys, aspsp_iss)
    rep.answers = verdicts.answers(rep.facts)
    return rep


def _check(bundle: Any, trust_bundle_pem: str, gateway_keys: dict, bank_keys: dict, trust_keys: dict,
           gateway_iss: str, bank_iss: str, trust_iss: str, aspsp_keys: dict | None, aspsp_iss: str | None) -> Report:
    rep = Report()
    why = _shape(bundle)
    if why:
        rep.fail("bundle_malformed", why)
        return rep
    b = bundle
    at = b["accepted_at"]
    intent = b["intent"]
    facts = rep.facts
    facts.version, facts.payment_id, facts.accepted_at = b["version"], b["payment_id"], at
    facts.subject, facts.intent_hash = intent["subject"], intent_hash(intent)

    # receipt (tokens.md section 3)
    receipt: dict = {}
    try:
        receipt = verify_jws(b["receipt"], bank_keys, "mandate-receipt+jwt")
        if receipt.get("iss") != bank_iss:
            raise JWSError(f"iss {receipt.get('iss')!r}")
        facts.receipt_signed = receipt
        if receipt.get("jti") != b["payment_id"]:
            raise JWSError("jti is not the payment id")
        if receipt.get("status") not in ("settled", "failed", "rejected", "unresolved"):
            raise JWSError(f"status {receipt.get('status')!r}")
        check_resolution(receipt)
        facts.receipt_valid = True
        rep.ok(f"receipt signed by the bank agent: {receipt['status']}")
        if receipt["status"] == "unresolved":
            rep.notes.append("payment outcome not determined: the bank has not confirmed whether the money moved; ask for the final receipt")
        elif "resolved_by" in receipt:
            rep.notes.append(f"the outcome is an operator's record of the bank's answer (bank reference {receipt['bank_reference']!r}), not the bank's own message")
    except JWSError as e:
        rep.fail("receipt_invalid", str(e))
        receipt = {}

    # approval assertion (tokens.md section 2)
    assertion: dict = {}
    if b.get("approval_assertion") is None:
        if receipt.get("approval_jti"):
            rep.fail("assertion_missing", f"the receipt names approval {receipt['approval_jti']} but the bundle has no assertion")
    else:
        facts.assertion_present = True
        try:
            assertion = verify_jws(b["approval_assertion"], gateway_keys, "mandate-approval+jwt")
            if assertion.get("iss") != gateway_iss or assertion.get("aud") not in ("bank-agent", ["bank-agent"]):
                raise JWSError(f"iss or aud {assertion.get('iss')!r} {assertion.get('aud')!r}")
            facts.assertion_signed = assertion
            if assertion.get("decision") != "approved":
                raise JWSError(f"decision {assertion.get('decision')!r}")
            iat, exp = assertion.get("iat"), assertion.get("exp")
            if not isinstance(iat, int) or not isinstance(exp, int) or not iat - LEEWAY <= at <= exp + LEEWAY:
                raise JWSError("the payment was not accepted while the approval was valid")
            rep.ok("approval assertion signed by the gateway")
        except JWSError as e:
            rep.fail("assertion_invalid", str(e))
            assertion = {}

    # agreement: intent hash, user, approval id, delegation
    h = facts.intent_hash
    for name, claims in (("receipt", receipt), ("assertion", assertion)):
        if claims and claims.get("intent_hash") != h:
            rep.fail("intent_mismatch", f"{name} intent_hash {claims.get('intent_hash')!r} is not the intent's {h}")
    if assertion and receipt and assertion.get("jti") != receipt.get("approval_jti"):
        rep.fail("approval_mismatch", f"assertion jti {assertion.get('jti')!r} != receipt approval_jti {receipt.get('approval_jti')!r}")
    serials = facts.serials = chain_serials(b["delegation"])
    if receipt:
        if not serials or receipt.get("delegation_serial") != serials[0]:
            rep.fail("delegation_mismatch", f"receipt delegation_serial {receipt.get('delegation_serial')!r} is not the payment certificate's")
        if receipt.get("accepted_at") != at:
            rep.fail("delegation_mismatch", f"receipt accepted_at {receipt.get('accepted_at')!r} != bundle accepted_at {at}")
    decision_evidence.check(b, receipt, rep)
    bank_response.check(b, receipt, assertion, aspsp_keys, aspsp_iss, rep)

    # audit segment and checkpoint (delegation.md section 9)
    entries = b["audit"]["entries"]
    chain_ok, head = True, None
    try:
        prev = b64d(entries[0]["prev_hash"])
        for i, e in enumerate(entries):
            if i and e["seq"] != entries[i - 1]["seq"] + 1:
                raise ValueError(f"seq {e['seq']} after {entries[i - 1]['seq']}")
            if b64d(e["prev_hash"]) != prev:
                raise ValueError(f"prev_hash of seq {e['seq']}")
            if entry_hash(prev, e) != b64d(e["entry_hash"]):
                raise ValueError(f"entry_hash of seq {e['seq']}")
            prev = b64d(e["entry_hash"])
        rep.ok(f"audit chain: {len(entries)} entries, seq {entries[0]['seq']} to {entries[-1]['seq']}")
    except (ValueError, KeyError) as ex:
        rep.fail("audit_chain_broken", str(ex))
        chain_ok = False
    if b["version"] == 1:
        try:
            cp = verify_jws(b["audit"]["checkpoint"], trust_keys, "mandate-checkpoint+jwt")
            if cp.get("iss") != trust_iss:
                raise JWSError(f"iss {cp.get('iss')!r}")
            if cp.get("count") != entries[-1]["seq"] or cp.get("head_hash") != entries[-1]["entry_hash"]:
                raise JWSError(f"checkpoint (count {cp.get('count')}) does not sign the last entry (seq {entries[-1]['seq']})")
            rep.ok(f"checkpoint signed by the trust authority over {cp['count']} entries")
            head = cp
        except JWSError as e:
            rep.fail("checkpoint_invalid", str(e))
    else:
        head = audit_v2(b, entries, trust_keys, trust_iss, rep)
    if chain_ok and head is not None:
        facts.audit_anchored = True
        facts.audit_covers = "audit_segment_short" not in rep.kinds() and reaches(entries[-1], head, at)
    # A renewal issues a new run certificate, so its entry is that certificate's issuance.
    logged = {e["serial"] for e in entries if e["action"] in ISSUANCE_ACTIONS and e["outcome"] == "ok"} if chain_ok else set()
    facts.issued = logged
    for s in serials[:-1]:  # the agent certificates; the intermediate is not issued through the log
        if s not in logged:
            rep.fail("issuance_not_logged", f"no logged issuance of certificate {s}")

    # certificates (delegation.md section 6) at accepted_at, revocations from the audit segment
    r = delegation_ref.verify(b["delegation"], trust_bundle_pem, at, {"serials": [], "issued_at": at}, b["peer_spiffe_id"],
                              receipt.get("sub", intent["subject"]),
                              {"scope": "payments:initiate", "payment": {"payee_id": intent["payee_id"], "currency": intent["currency"],
                                                                         "amount_minor": amount_minor(intent["amount"])}})
    if r.ok:
        try:
            revoked = revoked_serials(entries, serials, r.claims, at)
        except (ValueError, OverflowError) as error:
            rep.fail("certificate_invalid", "revocation time is unreadable: " + str(error))
            return rep
        if revoked:
            r = delegation_ref.verify(b["delegation"], trust_bundle_pem, at, {"serials": sorted(revoked), "issued_at": at}, b["peer_spiffe_id"],
                                      receipt.get("sub", intent["subject"]),
                                      {"scope": "payments:initiate", "payment": {"payee_id": intent["payee_id"], "currency": intent["currency"],
                                                                                 "amount_minor": amount_minor(intent["amount"])}})
    if r.ok:
        rep.ok(f"delegation verifies at accepted_at: payment certificate {serials[0]} for {intent['payee_id']}")
    else:
        rep.fail("certificate_invalid", f"{r.reason} ({r.rule})")
    facts.delegation_reason = "" if r.ok else r.reason
    # Is the chain genuine, whatever it allows? The same rules without validity time and R8 to R11.
    genuine = delegation_ref.verify(b["delegation"], trust_bundle_pem, at, {}, "", "", {}, disabled={"R3", "R8", "R9", "R10", "R11"})
    if genuine.ok:
        facts.chain_claims = genuine.claims
        try:
            facts.revoked = revoked_serials(entries, serials, genuine.claims, at)
        except ValueError:
            facts.revoked = None  # an entry's time is not readable

    users = [intent["subject"], *(c.get("sub") for c in (receipt, assertion) if c), *([r.claims.get("sub")] if r.ok else [])]
    if any(user != intent["subject"] for user in users):  # a signed sub can be any JSON value
        rep.fail("sub_mismatch", f"more than one user: {sorted(set(map(str, users)))}")
    return rep


def check_resolution(receipt: dict) -> None:
    """resolved_by and bank_reference (tokens.md section 3) come together, and only on a final outcome."""
    if "resolved_by" not in receipt and "bank_reference" not in receipt:
        return
    ref = receipt.get("bank_reference")
    if receipt.get("resolved_by") != "operator" or not isinstance(ref, str) or not ref:
        raise JWSError("resolved_by and bank_reference do not agree")
    if receipt.get("status") == "unresolved":
        raise JWSError("an unresolved payment cannot have been resolved")


def audit_v2(b: dict, entries: list[dict], trust_keys: dict, trust_iss: str, rep: Report) -> dict | None:
    """Version 2 (ADR D26): the segment's last entry is proven included in a signed tree head, and
    the segment runs past accepted_at + PROOF_MARGIN, or to a head not signed before acceptance (LEEWAY for
    clocks), so nothing logged at or before acceptance is missing from it. Returns the tree head if the segment is proven to be in it."""
    from datetime import datetime
    inc, last = b["audit"]["inclusion"], entries[-1]
    try:
        cp = tree_head(b["audit"]["checkpoint"], trust_keys, trust_iss)
        rep.ok(f"signed tree head from the trust authority over {cp['tree_size']} entries")
    except JWSError as e:
        rep.fail("checkpoint_invalid", str(e))
        return None
    try:
        path = [b64d(p) for p in inc["path"]]
        ok = inc["tree_size"] == cp["tree_size"] and inc["leaf_index"] == last["seq"] - 1 and \
            verify_inclusion(inc["leaf_index"], inc["tree_size"], leaf_hash(b64d(last["entry_hash"])), path, b64d(cp["root_hash"]))
    except ValueError:
        ok = False
    if not ok:
        rep.fail("inclusion_invalid", f"seq {last['seq']} is not proven included in the tree head of {cp['tree_size']} entries")
        return None
    rep.ok(f"audit seq {last['seq']} included in the signed tree head")
    try:
        last_at = datetime.fromisoformat(last["at"].replace("Z", "+00:00")).timestamp()
    except (ValueError, OverflowError):
        rep.fail("audit_segment_short", "last audit entry has an unreadable time")
        return cp
    if last_at <= b["accepted_at"] + PROOF_MARGIN and last["seq"] != cp["tree_size"]:
        rep.fail("audit_segment_short", f"the segment ends at seq {last['seq']}, before accepted_at + {PROOF_MARGIN} s and not at the head")
    elif last_at <= b["accepted_at"] and not (_int(cp.get("at")) and cp["at"] >= b["accepted_at"] - LEEWAY):
        # A head from before acceptance cannot show a revocation logged between the two.
        rep.fail("audit_segment_short", f"the segment ends at a head signed at {cp.get('at')!r}, before accepted_at {b['accepted_at']}")
    return cp


def reaches(last: dict, head: dict, at: int) -> bool:
    """Whether the segment shows everything logged up to acceptance: it ends later, or at a head signed at
    or after it (ADR D38). An older head could end before a revocation."""
    from datetime import datetime
    try:
        if datetime.fromisoformat(last["at"].replace("Z", "+00:00")).timestamp() > at:
            return True
    except ValueError:
        return False
    return last["seq"] == head.get("count") and _int(head.get("at")) and head["at"] >= at


def consistency(old_jws: Any, new_jws: Any, proof: Any, trust_keys: dict, trust_iss: str = TRUST_ISS) -> Report:
    """Check that the log behind new_jws extends the log behind old_jws (GET /v1/audit/consistency)."""
    rep = Report()
    try:
        old, new = tree_head(old_jws, trust_keys, trust_iss), tree_head(new_jws, trust_keys, trust_iss)
    except JWSError as e:
        rep.fail("checkpoint_invalid", str(e))
        rep.answers = [verdicts.history_extends(None, None, False)]
        return rep
    try:
        if not isinstance(proof, dict) or proof.get("first") != old["tree_size"] or proof.get("second") != new["tree_size"] \
                or not isinstance(proof.get("proof"), list):
            raise ValueError(f"the proof is not for sizes {old['tree_size']} and {new['tree_size']}")
        hs = [b64d(p) for p in proof["proof"]]
        if not verify_consistency(old["tree_size"], new["tree_size"], b64d(old["root_hash"]), b64d(new["root_hash"]), hs):
            raise ValueError("the newer tree does not extend the older one")
        rep.ok(f"the log of {new['tree_size']} entries extends the log of {old['tree_size']}")
    except (ValueError, TypeError) as e:
        rep.fail("consistency_invalid", str(e))
    rep.answers = [verdicts.history_extends(old, new, not rep.failures)]
    return rep


def revoked_serials(entries: list[dict], serials: list[str], claims: dict, at: int) -> set[str]:
    """Serials of the chain revoked by a logged revocation before accepted_at."""
    from datetime import datetime
    out: set[str] = set()
    agents = serials[:-1]
    for e in entries:
        if e["action"] != "revoke" or e["outcome"] != "ok":
            continue
        when = datetime.fromisoformat(e["at"].replace("Z", "+00:00")).timestamp()
        if when > at:
            continue
        by, value = e["detail"].get("by"), e["detail"].get("value")
        if by == "serial" and value in serials:
            out.add(value)
        elif (by, value) in (("run_id", claims.get("run_id")), ("sub", claims.get("sub")), ("workload", claims.get("workload"))):
            out.update(agents)
    return out


def _print(rep: Report, success: str, form: str = "text", **about: Any) -> int:
    if form == "json":
        print(json.dumps({"report_version": 1, **about,
                          "verification": {"valid": not rep.failures, "passed": rep.passed, "notes": rep.notes,
                                           "failures": [{"type": k, "detail": d} for k, d in rep.failures]},
                          "questions": [a.as_dict() for a in rep.answers]}, indent=2))
        return 1 if rep.failures else 0
    for what in rep.passed:
        print(f"ok   {what}")
    for what in rep.notes:
        print(f"note {what}")
    for kind, detail in rep.failures:
        print(f"FAIL {kind}: {detail}")
    if not rep.failures:
        print(f"ok   {success}")
    if rep.answers:
        print("\nQuestions. Each answer covers only the claim as worded." if not rep.failures else
              "\nQuestions. THE EVIDENCE FAILED VERIFICATION (see FAIL above); an answer uses only the parts that verified.")
    for a in rep.answers:
        print(f"{verdicts.TEXT[a.verdict]:<21}{a.question.claim} [{a.question.id}]")
        shown = [f"{k} {json.dumps(v)}" for k, v in a.details.items() if v is not None]
        print(f"{'':<21}why: {', '.join([*a.reasons, *shown])}; source: {a.question.source}")
        for limit in a.question.limits:
            print(f"{'':<21}limit: {limit}")
    return 1 if rep.failures else 0


def _unreadable(kind: str, e: Exception, form: str, answers: list[verdicts.Answer], **about: Any) -> int:
    rep = Report(answers=answers)
    rep.fail(kind, str(e))
    return _print(rep, "", form, **about)


def main_consistency(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="mandate_verify.py consistency", description="check that two signed tree heads are consistent")
    ap.add_argument("old", help="older checkpoint (JWS)")
    ap.add_argument("new", help="newer checkpoint (JWS)")
    ap.add_argument("proof", help="JSON from GET /v1/audit/consistency")
    ap.add_argument("--trust-jwks", required=True)
    ap.add_argument("--trust-iss", default=TRUST_ISS)
    ap.add_argument("--format", choices=("text", "json"), default="text")
    a = ap.parse_args(argv)
    try:
        old, new = (Path(x).read_text(encoding="utf-8").strip() for x in (a.old, a.new))
        proof = json.loads(Path(a.proof).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        return _unreadable("consistency_invalid", e, a.format, [verdicts.history_extends(None, None, False)])
    return _print(consistency(old, new, proof, load_jwks(a.trust_jwks), a.trust_iss), "audit log consistent", a.format)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["consistency"]:
        return main_consistency(argv[1:])
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("bundle")
    ap.add_argument("--trust-bundle", required=True, help="PEM: root and trust authority intermediates")
    ap.add_argument("--gateway-jwks", required=True, help="approval assertion keys")
    ap.add_argument("--bank-jwks", required=True, help="receipt keys")
    ap.add_argument("--trust-jwks", required=True, help="checkpoint keys")
    ap.add_argument("--aspsp-jwks", help="the external bank's response signing keys, from the bank itself (version 4)")
    ap.add_argument("--aspsp-iss", help="the external bank's issuer in its response signatures; needed with --aspsp-jwks")
    ap.add_argument("--gateway-iss", default=GATEWAY_ISS)
    ap.add_argument("--bank-iss", default=BANK_ISS)
    ap.add_argument("--trust-iss", default=TRUST_ISS)
    ap.add_argument("--format", choices=("text", "json"), default="text")
    a = ap.parse_args(argv)
    if bool(a.aspsp_jwks) != bool(a.aspsp_iss):
        ap.error("--aspsp-jwks and --aspsp-iss go together")
    about = {"bundle_version": None, "payment_id": None, "accepted_at": None}
    try:
        bundle = decision_loads(Path(a.bundle).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return _unreadable("bundle_malformed", e, a.format, verdicts.answers(verdicts.Facts()), **about)
    rep = verify(bundle, Path(a.trust_bundle).read_text(encoding="utf-8"), load_jwks(a.gateway_jwks), load_jwks(a.bank_jwks), load_jwks(a.trust_jwks),
                 gateway_iss=a.gateway_iss, bank_iss=a.bank_iss, trust_iss=a.trust_iss,
                 aspsp_keys=bank_response.load_jwks(a.aspsp_jwks) if a.aspsp_jwks else None, aspsp_iss=a.aspsp_iss)
    if rep.facts.version:
        about = {"bundle_version": rep.facts.version, "payment_id": rep.facts.payment_id, "accepted_at": rep.facts.accepted_at}
    return _print(rep, "evidence bundle verifies", a.format, **about)


if __name__ == "__main__":
    sys.exit(main())
