#!/usr/bin/env python3
"""Generate contracts/testdata/intent-vectors.json.

The expected canonical strings are produced by an independent route (json.dumps with
ensure_ascii=False and sort_keys=True, then fixing the two places where Python differs from
ECMAScript), so the vectors do not simply restate any one service's implementation.
"""
import base64
import hashlib
import json
import pathlib


def ecmascript_dumps(obj: dict) -> str:
    s = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    # Python emits \u001f-style escapes in lowercase already and uses \b\f\n\r\t; it also leaves
    # U+2028/U+2029 and DEL literal, which matches ECMAScript. Python escapes nothing else
    # when ensure_ascii=False, so the output already equals JSON.stringify for flat string maps.
    return s


def h(s: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(s.encode("utf-8")).digest()).rstrip(b"=").decode()


BASE = {
    "amount": "1450.00",
    "currency": "INR",
    "mandate_id": "vrp-consent-7f3a",
    "payee_id": "payee-bescom-001",
    "reference": "BESCOM Oct 2026",
    "subject": "3f6c1a2e-9b7d-4f1e-8a55-0c2d9e4b7a10",
}

canonicalization = [
    ("baseline", BASE),
    ("malayalam_and_emoji", {**BASE, "reference": "വൈദ്യുതി ബിൽ ⚡ ഒക്ടോബർ"}),
    ("quotes_backslash", {**BASE, "reference": 'He said "pay" \\ now'}),
    ("named_controls", {**BASE, "reference": "a\bb\fc\nd\re\tf"}),
    ("other_controls", {**BASE, "reference": "x\u0000y\u001fz\u000b"}),
    ("line_separators_literal", {**BASE, "reference": "p q r\u007f"}),
    ("html_chars_literal", {**BASE, "reference": "<a&b>"}),
    ("key_order_input_shuffled", dict(reversed(list(BASE.items())))),
]

invalid = [
    ("missing_member", {k: v for k, v in BASE.items() if k != "mandate_id"}),
    ("extra_member", {**BASE, "account": "1234"}),
    ("amount_no_fraction", {**BASE, "amount": "1450"}),
    ("amount_three_fraction", {**BASE, "amount": "1450.000"}),
    ("amount_leading_zero", {**BASE, "amount": "01450.00"}),
    ("amount_negative", {**BASE, "amount": "-5.00"}),
    ("amount_zero", {**BASE, "amount": "0.00"}),
    ("amount_exponent", {**BASE, "amount": "1e3"}),
    ("currency_lower", {**BASE, "currency": "inr"}),
    ("reference_too_long", {**BASE, "reference": "x" * 36}),
    ("reference_control", {**BASE, "reference": "a\nb"}),
    ("reference_empty", {**BASE, "reference": ""}),
    ("non_string_value", {**BASE, "amount": 1450.0}),
]

valid_extra = [
    ("min_amount", {**BASE, "amount": "0.01"}),
    ("max_amount", {**BASE, "amount": "999999999999.99"}),
    ("reference_35", {**BASE, "reference": "y" * 35}),
    ("reference_unicode_35_codepoints", {**BASE, "reference": "ബ" * 35}),
]

out = {
    "description": "Golden vectors for canonical-intent.md. canonicalization: JCS + hash only (no validation). "
    "valid/invalid: validation rules.",
    "canonicalization": [
        {"name": n, "input": o, "canonical": ecmascript_dumps(o), "intent_hash": h(ecmascript_dumps(o))}
        for n, o in canonicalization
    ],
    "valid": [{"name": n, "input": o, "intent_hash": h(ecmascript_dumps(o))} for n, o in [*valid_extra, ("baseline", BASE)]],
    "invalid": [{"name": n, "input": o} for n, o in invalid],
}

path = pathlib.Path(__file__).resolve().parents[1] / "testdata" / "intent-vectors.json"
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(f"wrote {path}")
