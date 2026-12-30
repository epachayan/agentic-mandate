"""The external bank's own signed answer about a payment (evidence bundle version 4, ADR D40).

The bank (in UK Open Banking terms the ASPSP) signs the exact response body: a detached JWS, PS256, with
three critical headers. Its keys and issuer are the caller's, from the bank or its directory, never from
Mandate. The bank agent applies the same signature rules (BankResponseVerifier.cs) before it stores one.
"""

from __future__ import annotations

import base64
import json
import re
from decimal import Decimal
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from decision_canonical import loads

PREFIX = "http://openbanking.org.uk/"
CRITICAL = sorted(PREFIX + name for name in ("iat", "iss", "tan"))
TRUST_ANCHOR = "openbanking.org.uk"
DETACHED = re.compile(r"([A-Za-z0-9_-]+)\.\.([A-Za-z0-9_-]+)", re.ASCII)
AMOUNT = re.compile(r"[0-9]{1,13}(\.[0-9]{1,5})?", re.ASCII)
COMPLETED = ("AcceptedSettlementCompleted", "AcceptedCreditSettlementCompleted")
# What the bank agent's receipt says for each final answer of the bank.
RECORDED = {**dict.fromkeys(COMPLETED, "settled"), "Rejected": "rejected"}


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def load_keys(doc: dict) -> dict[str, rsa.RSAPublicKey]:
    """The RSA signing keys of a JWKS document, by kid. Raises ValueError if there are none."""
    keys = {}
    for k in doc.get("keys", []):
        if k.get("kty") == "RSA" and k.get("use", "sig") == "sig" and k.get("kid"):
            key = rsa.RSAPublicNumbers(int.from_bytes(_b64d(k["e"]), "big"), int.from_bytes(_b64d(k["n"]), "big")).public_key()
            if key.key_size >= 2048:
                keys[k["kid"]] = key
    if not keys:
        raise ValueError("no RSA signing key of at least 2048 bits")
    return keys


def load_jwks(path: str) -> dict[str, rsa.RSAPublicKey]:
    return load_keys(json.loads(Path(path).read_text(encoding="utf-8")))


def _need(condition: object, what: str) -> None:
    if not condition:
        raise ValueError(what)


def authenticate(response: dict[str, str], keys: dict[str, rsa.RSAPublicKey], issuer: str) -> tuple[dict, dict]:
    """The signed body's Data and the JWS header. Raises ValueError."""
    parts = DETACHED.fullmatch(response["signature"])
    if parts is None:
        raise ValueError("not a detached JWS")
    head = loads(_b64d(parts[1]))
    _need(isinstance(head, dict) and head.get("alg") == "PS256", "alg is not PS256")
    crit = head.get("crit")
    _need(isinstance(crit, list) and all(isinstance(c, str) for c in crit) and sorted(crit) == CRITICAL, "crit is not the three Open Banking headers")
    _need(type(head.get(PREFIX + "iat")) is int and head.get(PREFIX + "iss") == issuer and head.get(PREFIX + "tan") == TRUST_ANCHOR, "iat, iss or tan")
    kid = head.get("kid")
    key = keys.get(kid) if isinstance(kid, str) else None
    if key is None:
        raise ValueError(f"unknown kid {kid!r}")
    body = response["body"].encode("utf-8")
    signed = f"{parts[1]}.{base64.urlsafe_b64encode(body).rstrip(b'=').decode()}".encode()
    try:
        key.verify(_b64d(parts[2]), signed, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    except InvalidSignature:
        raise ValueError("bad signature") from None
    doc = loads(body)
    data = doc.get("Data") if isinstance(doc, dict) else None
    if not isinstance(data, dict):
        raise ValueError("the body has no Data")
    return data, head


def _at(value: Any, *path: str) -> Any:
    for step in path:
        value = value.get(step) if isinstance(value, dict) else None
    return value


def _masked(identification: Any) -> str | None:
    """The account as an approval prompt shows it (Payee.MaskedAccount in the bank agent)."""
    if not isinstance(identification, str):
        return None
    hidden = len(identification) - 4
    return "X" * min(8, hidden) + identification[-4:] if hidden > 0 else "X" * len(identification)


def differences(data: dict, intent: dict, receipt: dict, assertion: dict) -> list[str]:
    """Where the bank's answer is not about this payment. An absent or malformed member differs."""
    amount = _at(data, "Instruction", "InstructedAmount", "Amount")
    pairs = {"EndToEndIdentification": (_at(data, "Instruction", "EndToEndIdentification"), receipt.get("end_to_end_id")),
             "DomesticVRPId": (data.get("DomesticVRPId"), receipt.get("bank_payment_id")),
             "ConsentId": (data.get("ConsentId"), intent["mandate_id"]),
             "Currency": (_at(data, "Instruction", "InstructedAmount", "Currency"), intent["currency"])}
    out = [name for name, (theirs, ours) in pairs.items() if not isinstance(theirs, str) or not theirs or theirs != ours]
    if not isinstance(amount, str) or not AMOUNT.fullmatch(amount) or Decimal(amount) != Decimal(intent["amount"]):
        out.append("Amount")
    # The registry's account is not in a bundle, but the approval signs the masked one the user was shown.
    shown = _at(assertion, "display", "masked_account")
    if shown is not None and shown != _masked(_at(data, "Instruction", "CreditorAccount", "Identification")):
        out.append("CreditorAccount")
    return out


def check(bundle: dict, receipt: dict, assertion: dict, keys: dict[str, rsa.RSAPublicKey] | None, issuer: str | None, report: Any) -> None:
    """Verify the answer, compare it with the payment, and record what the bank said."""
    if bundle["version"] < 4:
        return
    facts = report.facts
    if not keys or not issuer:
        facts.bank_response = "unchecked"
        report.notes.append("the external bank's signed response was not checked: give the bank's own keys and issuer (--aspsp-jwks, --aspsp-iss)")
        return
    facts.bank_response = "invalid"
    try:
        data, head = authenticate(bundle["bank_response"], keys, issuer)
        status = data.get("Status")
        _need(isinstance(status, str) and status in RECORDED, f"Status {status!r} is not final")
    except (ValueError, KeyError, TypeError, RecursionError) as e:
        report.fail("bank_response_invalid", str(e))
        return
    facts.bank_response = "unbound"
    if not receipt:
        return  # receipt_invalid is already reported; nothing ties the answer to this payment
    differ = differences(data, bundle["intent"], receipt, assertion)
    if differ:
        report.fail("bank_response_mismatch", "the bank's answer is about another payment: " + ", ".join(differ))
        return
    facts.bank_response = "bound"
    facts.bank_statement = {"bank_status": status, "bank_payment_id": data["DomesticVRPId"], "bank_signed_at": head[PREFIX + "iat"],
                            "bank_status_updated_at": data.get("StatusUpdateDateTime") if isinstance(data.get("StatusUpdateDateTime"), str) else None}
    if receipt.get("status") != RECORDED[status]:
        report.fail("bank_response_mismatch", f"the bank says {status}, the receipt says {receipt.get('status')}")
        return
    report.ok(f"the external bank's signed response: {status} for {data['DomesticVRPId']}")
