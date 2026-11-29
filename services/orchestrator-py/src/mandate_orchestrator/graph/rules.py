"""Deterministic checks between the model and the money. Pure functions, unit tested."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

_CURRENCY_MARKS = re.compile(r"(₹|rs\.?|inr|rupees?)", re.IGNORECASE)
_NUMBER = re.compile(r"\d[\d,]*(?:\.\d{1,2})?")


def normalize_amount(amount_text: str | None) -> str | None:
    """'Rs. 1,450.00' -> '1450.00'. Rejects anything ambiguous rather than guessing."""
    if not amount_text:
        return None
    t = _CURRENCY_MARKS.sub(" ", amount_text)
    numbers = _NUMBER.findall(t)
    if len(numbers) != 1:
        return None
    raw = numbers[0]
    if not re.fullmatch(r"\d{1,3}(,\d{2,3})*(\.\d{1,2})?|\d+(\.\d{1,2})?", raw):
        return None
    try:
        value = Decimal(raw.replace(",", "")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    except InvalidOperation:
        return None
    if value <= 0 or value >= Decimal("1000000000000"):
        return None
    return f"{value:.2f}"


# An amount printed as money: a rupee mark before the number, or "INR"/"rupees" after it. Marks
# must not be the tail of a word ("yours 2026" is not "rs 2026").
_PRICED = re.compile(r"(?<![a-z])(?:₹|rs\.?|inr|rupees?)\s*(\d[\d,]*(?:\.\d{1,2})?)"
                     r"|(\d[\d,]*(?:\.\d{1,2})?)\s*(?:inr|rupees?)(?![a-z])", re.IGNORECASE)


def amount_appears_in(amount: str, text: str) -> bool:
    """Guard against a hallucinated amount: the normalised amount must be printed in the email as
    money, next to a currency mark. A date, year, consumer number or other bare number in the email
    does not count (ADR D31)."""
    for m in _PRICED.finditer(text):
        raw = m.group(1) or m.group(2)
        try:
            if Decimal(raw.replace(",", "")).quantize(Decimal("0.01")) == Decimal(amount):
                return True
        except InvalidOperation:
            continue
    return False


def currency_of(amount_text: str | None) -> str | None:
    """The currency the extracted amount text itself shows, decided in code. Only INR marks are
    recognised; anything else (no mark, "$", "EUR") is None, so the bill is not paid (ADR D31)."""
    if not amount_text:
        return None
    return "INR" if _PRICED.search(amount_text) else None


# Public suffixes under which a sender may skip the approval prompt (ADR D34). Operator
# configuration (MANDATE_AUTOPAY_SENDER_SUFFIXES), never model output. A sender under any other
# suffix, such as bescom.xyz or bescom.co.uk, always gets a prompt.
AUTOPAY_SENDER_SUFFIXES: tuple[str, ...] = (
    "in", "co.in", "gov.in", "org.in", "net.in", "nic.in", "ac.in", "res.in", "gen.in", "firm.in", "ind.in", "com",
)


def parse_suffixes(value: str) -> tuple[str, ...]:
    """'in, co.in,.COM' -> ('in', 'co.in', 'com'): comma separated, case and leading dots ignored."""
    return tuple(s for s in (p.strip().lstrip(".").casefold() for p in value.split(",")) if s)


def _registrable_label(sender: str, suffixes: tuple[str, ...]) -> str:
    """The label registered under one of the allowed public suffixes: "bescom" for
    ebill@mail.bescom.co.in. The longest matching suffix wins; no match gives ""."""
    if "@" not in sender:
        return ""
    labels = [x for x in sender.rsplit("@", 1)[-1].strip().rstrip(">").casefold().split(".") if x]
    best = 0
    for suffix in suffixes:
        parts = suffix.split(".")
        if len(parts) > best and len(labels) > len(parts) and labels[-len(parts):] == parts:
            best = len(parts)
    return labels[-best - 1] if best else ""


def sender_matches(sender: str, payee: dict, suffixes: tuple[str, ...] = AUTOPAY_SENDER_SUFFIXES) -> bool:
    """True when the email's sender domain is the payee's own: the domain ends in an allowed public
    suffix and the label registered under it equals a word of the payee's display name or an
    alias, or an alias written as one word. A forwarded bill, a look-alike domain
    (bescom-billing.example), the payee's name under another suffix (bescom.xyz) or a free mail
    domain does not match, so a payment from it needs a human approval (ADR D31, D34). The From
    header is not authenticated (no DKIM check) and the suffix list cannot tell who registered a
    name, so this narrows auto-payment; it does not prove who sent the email."""
    label = _registrable_label(sender, suffixes)
    if len(label) < 3:
        return False
    names = [payee.get("display_name", ""), *(payee.get("aliases", []) or [])]
    words = set().union(*(_tokens(n) for n in names))
    joined = {re.sub(r"[^\w]+", "", unicodedata.normalize("NFKC", n).casefold()) for n in names}
    return label in words or label in joined


def _tokens(s: str) -> set[str]:
    s = unicodedata.normalize("NFKC", s).casefold()
    return {t for t in re.split(r"[^\w]+", s) if len(t) >= 3 and t not in {"the", "and", "ltd", "limited", "pvt", "bill", "billing", "com", "www"}}


@dataclass(frozen=True)
class PayeeMatch:
    payee: dict
    score: float


def match_payee(biller_name: str, sender: str, payees: list[dict]) -> PayeeMatch | None:
    """Best registered payee for a biller, or None if there is no clear winner.

    Matching uses display names and aliases the user registered at their bank, plus the sender's
    domain. Ties are refused: an ambiguous match goes back to the user, never to a guess.
    """
    domain = sender.rsplit("@", 1)[-1].rstrip(">").casefold() if "@" in sender else ""
    want = _tokens(biller_name) | _tokens(domain.split(".")[0] if domain else "")
    if not want:
        return None
    scored: list[PayeeMatch] = []
    for p in payees:
        have = _tokens(p.get("display_name", "")) | set().union(*(_tokens(a) for a in p.get("aliases", []) or [""]))
        if not have:
            continue
        overlap = len(want & have)
        if overlap:
            scored.append(PayeeMatch(p, overlap / len(want | have)))
    if not scored:
        return None
    scored.sort(key=lambda m: m.score, reverse=True)
    if len(scored) > 1 and scored[0].score - scored[1].score < 0.15:
        return None
    return scored[0]


def pick_mandate(mandates: list[dict], currency: str) -> dict | None:
    live = [m for m in mandates if m.get("status") == "authorised" and m.get("currency") == currency]
    return live[0] if len(live) == 1 else None


_REF_SAFE = re.compile(r"[^\w .\-/]", re.UNICODE)


def reference(payee_name: str, period: str | None) -> str:
    """Remittance reference: printable, at most 35 code points."""
    ref = f"{payee_name} {period or ''}".strip()
    ref = _REF_SAFE.sub(" ", unicodedata.normalize("NFKC", ref))
    ref = re.sub(r"\s+", " ", ref).strip()
    return (ref or "Bill payment")[:35].rstrip()


def safe_search_term(hint: str | None) -> str:
    if not hint:
        return ""
    return " ".join(re.findall(r"[\w\-]+", hint, re.UNICODE)[:4])


def format_inr(amount: str) -> str:
    whole, frac = amount.split(".")
    if len(whole) > 3:
        head, last3 = whole[:-3], whole[-3:]
        groups: list[str] = []
        while len(head) > 2:
            groups.insert(0, head[-2:])
            head = head[:-2]
        if head:
            groups.insert(0, head)
        whole = ",".join([*groups, last3])
    return f"₹{whole}.{frac}"


# ---- delegation scopes (BRIEF section 4, ADR D15) ---------------------------------------------
# A fixed table in code. The classification picks a row; nothing the model writes can add a scope,
# and the table's rows are the only scope sets that can ever be requested.

PAY_BILL_SCOPES: tuple[str, ...] = ("approvals:request", "mail:read", "notify:send", "payees:read", "payments:initiate")
DEFAULT_SCOPES: tuple[str, ...] = ("notify:send",)
PAYMENT_SCOPES: tuple[str, ...] = ("payments:initiate",)


def delegation_scopes(intent_kind: object) -> tuple[str, ...]:
    """Scopes for a run agent certificate, from the classified intent only.

    Anything that is not exactly the string "pay_bill" (other intents, unclear output, objects,
    lists, strings that merely mention scopes) gets the default row.
    """
    return PAY_BILL_SCOPES if type(intent_kind) is str and intent_kind == "pay_bill" else DEFAULT_SCOPES
