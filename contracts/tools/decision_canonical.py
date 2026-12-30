"""Canonical JSON for D36's integer-only decision evidence profile.

RFC 8785 string escaping and UTF-16 property ordering apply recursively. Decision
inputs and records deliberately exclude fractional/unsafe JSON numbers.
"""

from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

MAX_INTEGER = 9_007_199_254_740_991


def _string(value: str) -> str:
    value.encode("utf-8", errors="strict")  # reject lone surrogates
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def canonical(value: Any) -> bytes:
    """Return the one canonical UTF-8 encoding, rejecting unsupported values."""
    def emit(item: Any) -> str:
        if item is None:
            return "null"
        if type(item) is bool:
            return "true" if item else "false"
        if type(item) is int and abs(item) <= MAX_INTEGER:
            return str(item)
        if isinstance(item, str):
            return _string(item)
        if isinstance(item, list):
            return "[" + ",".join(emit(child) for child in item) + "]"
        if isinstance(item, dict) and all(isinstance(key, str) for key in item):
            keys = sorted(item, key=lambda key: key.encode("utf-16-be", errors="strict"))
            return "{" + ",".join(_string(key) + ":" + emit(item[key]) for key in keys) + "}"
        raise ValueError("decision JSON requires safe integers, strings, booleans, null, arrays and objects")
    return emit(value).encode("utf-8")


def digest_bytes(value: bytes) -> str:
    """SHA-256 in the contract's unpadded base64url encoding."""
    return base64.urlsafe_b64encode(hashlib.sha256(value).digest()).rstrip(b"=").decode("ascii")


def digest(value: Any) -> str:
    """Hash canonical decision JSON."""
    return digest_bytes(canonical(value))


def loads(text: str | bytes) -> Any:
    """Decode JSON without permitting duplicate object members or NaN/Infinity."""
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON member: " + key)
            result[key] = value
        return result

    def constant(value: str) -> None:
        raise ValueError("invalid JSON constant: " + value)

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
