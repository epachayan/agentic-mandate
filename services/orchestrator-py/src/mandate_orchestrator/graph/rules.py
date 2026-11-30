"""Deterministic checks between the model and the money. Pure functions, unit tested."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation

# One lexical grammar for extraction, currency detection and grounding (ADR D31).
# Scan the entire numeric candidate before validating it; never match a valid prefix
# of a malformed number. ASCII digits are intentional for the payment wire format.
_NUMBER = re.compile(r"[0-9]+(?:[.,][0-9]+)*")
_GROUPED = re.compile(r"(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+|"
                      r"[0-9]{1,2}(?:,[0-9]{2})*,[0-9]{3})(?:\.[0-9]{1,2})?")
_PREFIX = re.compile(r"(?<!\w)(?:rs\.?|inr|rupees?)\s*$|₹\s*$", re.IGNORECASE)
_SUFFIX = re.compile(r"\s*(?:inr|rupees?)(?!\w)", re.IGNORECASE)
_SIGN = re.compile(r"[-+\u2212\u2010-\u2015\ufe63\uff0b\uff0d]\s*$")
# Explicit common foreign currency markers, not a comprehensive currency detector.
_FOREIGN = re.compile(r"(?<!\w)(?:USD|EUR|GBP|JPY|CNY|CAD|AUD|CHF|SGD|HKD|AED|"
                      r"SAR|NZD|RUB|KRW|THB|MYR|IDR|BDT|PKR|LKR|NPR)(?!\w)", re.IGNORECASE)


@dataclass(frozen=True)
class _MoneyToken:
    amount: str
    currency: str | None
    start: int
    end: int


def _foreign_at_edge(text: str, *, before: bool) -> bool:
    text = text.strip()
    if not text:
        return False
    edge = text[-1] if before else text[0]
    if unicodedata.category(edge) == "Sc" and edge != "₹":
        return True
    return any((m.end() == len(text) if before else m.start() == 0)
               for m in _FOREIGN.finditer(text))


def _money_tokens(text: str) -> Iterator[_MoneyToken]:
    """Yield validated positive tokens, with optional explicit INR markers."""
    for number in _NUMBER.finditer(text):
        raw = number.group()
        if not _GROUPED.fullmatch(raw):
            continue
        start, end = number.span()
        prefix = _PREFIX.search(text[:start])
        suffix = _SUFFIX.match(text, end)
        if prefix:
            start = prefix.start()
        if suffix:
            end = suffix.end()
        left, right = text[:start], text[end:]
        # No matching inside identifiers, decimals or signed numbers. Check the
        # sign outside the currency marker too, including intervening whitespace.
        if (left and (left[-1].isalnum() or left[-1] in "_.,")) or _SIGN.search(left):
            continue
        if right and (right[0].isalnum() or right[0] == "_" or re.match(r"[.,][.,0-9]", right)):
            continue
        if _foreign_at_edge(left, before=True) or _foreign_at_edge(right, before=False):
            continue
        # Do not accept an adjacent trailing sign. Conventional Indian /- is
        # punctuation, not a negative sign; parentheses remain ambiguous.
        if re.match(r"\s*[-+\u2212\u2010-\u2015\ufe63\uff0b\uff0d]", right):
            continue
        try:
            value = Decimal(raw.replace(",", ""))
            if not Decimal(0) < value < Decimal("1000000000000"):
                continue
        except InvalidOperation:
            continue
        yield _MoneyToken(f"{value:.2f}", "INR" if prefix or suffix else None, start, end)


def _extracted_money(text: str | None) -> _MoneyToken | None:
    """An extraction must contain one complete token, not arbitrary prose."""
    if not text:
        return None
    text = text.strip()
    if text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    if text.endswith("/-"):
        text = text[:-2].rstrip()
    tokens = list(_money_tokens(text))
    if len(tokens) != 1 or tokens[0].start != 0 or tokens[0].end != len(text):
        return None
    return tokens[0]


def normalize_amount(amount_text: str | None) -> str | None:
    """Normalize one complete positive amount; bare amounts remain supported."""
    token = _extracted_money(amount_text)
    return token.amount if token else None


def amount_appears_in(amount: str, text: str) -> bool:
    """Ground a canonical amount in an explicitly INR-priced token, not a balance proof."""
    return any(token.currency == "INR" and token.amount == amount for token in _money_tokens(text))


def currency_of(amount_text: str | None) -> str | None:
    """Only a complete, explicitly INR-priced extraction establishes currency."""
    token = _extracted_money(amount_text)
    return token.currency if token else None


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
