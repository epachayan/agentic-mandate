"""Canonical payment intent (contracts/canonical-intent.md).

The intent hash binds the approval the user gave on WhatsApp to the payment the bank agent
executes. This module is held to the golden vectors shared with the Go and C# services.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import asdict, dataclass

MEMBERS = ("amount", "currency", "mandate_id", "payee_id", "reference", "subject")
_AMOUNT = re.compile(r"^(0|[1-9][0-9]{0,11})\.[0-9]{2}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")


class InvalidIntent(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Intent:
    amount: str
    currency: str
    mandate_id: str
    payee_id: str
    reference: str
    subject: str

    @classmethod
    def parse(cls, obj: object) -> Intent:
        """Strict: exactly the six members, all strings, then validation."""
        if not isinstance(obj, dict):
            raise InvalidIntent("intent must be an object")
        unknown = set(obj) - set(MEMBERS)
        if unknown:
            raise InvalidIntent(f"unknown member {sorted(unknown)[0]!r}")
        missing = [m for m in MEMBERS if m not in obj]
        if missing:
            raise InvalidIntent(f"missing member {missing[0]!r}")
        for m in MEMBERS:
            if not isinstance(obj[m], str):
                raise InvalidIntent(f"member {m!r} must be a string")
        intent = cls(**{m: obj[m] for m in MEMBERS})
        intent.validate()
        return intent

    def validate(self) -> None:
        if not _AMOUNT.match(self.amount) or self.amount == "0.00":
            raise InvalidIntent("amount must be a positive decimal with two fraction digits")
        if not _CURRENCY.match(self.currency):
            raise InvalidIntent("currency must be an ISO 4217 code")
        for name, value, hi in (("mandate_id", self.mandate_id, 128), ("payee_id", self.payee_id, 128),
                                ("subject", self.subject, 255), ("reference", self.reference, 35)):
            if not 1 <= len(value) <= hi:  # len() counts code points, as the contract requires
                raise InvalidIntent(f"{name} must be 1-{hi} characters")
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in self.reference):
            raise InvalidIntent("reference contains a control character")

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

    def hash(self) -> str:
        return hash_map(self.to_dict())

    @property
    def amount_minor(self) -> int:
        whole, frac = self.amount.split(".")
        return int(whole) * 100 + int(frac)


def canonicalize(m: dict[str, str]) -> str:
    """RFC 8785 JCS restricted to a flat object of strings with ASCII keys."""
    return "{" + ",".join(f"{_quote(k)}:{_quote(m[k])}" for k in sorted(m)) + "}"


_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _quote(s: str) -> str:
    out = ['"']
    for ch in s:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def hash_map(m: dict[str, str]) -> str:
    digest = hashlib.sha256(canonicalize(m).encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
