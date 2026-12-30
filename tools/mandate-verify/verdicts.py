"""Answers to dispute questions from a checked evidence bundle (ADR D38, contracts/evidence.md).

mandate_verify.py records Facts where a check succeeds; nothing here reads the bundle or the printed text.
A verdict is about the claim as worded, never about the world outside the evidence:

    settled               every fact the claim needs is present, signed and bound to this payment
    contradicted          a signed statement, bound to this payment, says the opposite
    cannot_be_determined  anything else, including missing, altered or unverifiable evidence
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SETTLED, CONTRADICTED, UNDETERMINED = "settled", "contradicted", "cannot_be_determined"
TEXT = {SETTLED: "settled", CONTRADICTED: "contradicted", UNDETERMINED: "cannot be determined"}
LEEWAY = 30
# Refusals that a genuine certificate chain, bound to this payment, states about the payment itself.
# peer_mismatch is not here: the bundle's peer_spiffe_id is not signed by anyone.
SEMANTIC = frozenset({"not_yet_valid", "expired", "scope_widening", "ttl_exceeds_parent", "ceiling_exceeds_parent",
                      "currency_mismatch_parent", "revoked", "sub_mismatch", "scope_missing", "kind_mismatch", "payee_mismatch",
                      "currency_mismatch", "amount_exceeds"})


@dataclass
class Facts:
    """What the checks established. A default means "not established"."""

    version: int = 0  # 0: the bundle is malformed
    payment_id: str = ""
    subject: str = ""
    intent_hash: str = ""
    accepted_at: int = 0
    receipt_signed: dict | None = None  # signed by the bank agent; its content may still be unusable
    receipt_valid: bool = False
    assertion_present: bool = False
    assertion_signed: dict | None = None  # signed by the gateway for the bank agent, whatever it decided
    serials: list[str] = field(default_factory=list)  # payment, run, intermediate
    chain_claims: dict | None = None  # the payment certificate's claims, once the chain itself is genuine
    delegation_reason: str | None = None  # why the chain was refused; "" if it was accepted
    audit_anchored: bool = False  # the entries are chained and signed for by the trust authority
    audit_covers: bool = False  # and they reach past acceptance
    issued: set[str] = field(default_factory=set)
    revoked: set[str] | None = None  # None: could not be looked up
    decision: str = "absent"  # absent | unbound | inconsistent | valid (decision_evidence.py)
    decision_record: dict | None = None  # only when bound to the receipt
    bank_response: str = "absent"  # absent | unchecked | invalid | unbound | bound (bank_response.py)
    bank_statement: dict | None = None  # what the external bank signed, only when about this payment


@dataclass(frozen=True)
class Question:
    id: str
    claim: str
    source: str
    evidence: tuple[str, ...]
    limits: tuple[str, ...]


@dataclass(frozen=True)
class Answer:
    question: Question
    verdict: str
    reasons: list[str]
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        q = self.question
        return {"id": q.id, "claim": q.claim, "verdict": self.verdict, "reasons": self.reasons, "source": q.source,
                "evidence": list(q.evidence), "limits": list(q.limits), "details": self.details}


RECORDS_BOUND = Question(
    "records_bound", "The signed records in this bundle are about this payment, intent, user, acceptance time and delegation",
    "the bank agent and trust authority, each by its own signature; the gateway if an approval assertion authenticates",
    ("receipt", "approval_assertion", "delegation", "decision_evidence"),
    ("Says that the records belong together, not that the payment was right or that it was made",))
GATEWAY_APPROVAL = Question(
    "gateway_approval", "The approval in this bundle is the gateway's valid approval of exactly this payment at acceptance",
    "the gateway's signature", ("approval_assertion", "receipt.approval_jti"),
    ("Without an approval in the bundle this is not determined, even if none was needed",
     "Does not show that the approval was used only once"))
DELEGATED_AUTHORITY = Question(
    "delegated_authority", "The delegation in this bundle allowed this payment, to this payee and for this amount, at acceptance",
    "the trust authority's certificates and audit log", ("delegation", "receipt.delegation_serial", "audit"),
    ("The caller's identity is the bank's unsigned record", "Does not cover the bank's policy or the user's approval"))
UNREVOKED = Question(
    "unrevoked_at_acceptance", "The supplied audit log segment holds no revocation of this delegation at or before acceptance",
    "the trust authority's signed audit log", ("audit",),
    ("Covers the supplied segment only, by the trust authority's clock", "A later revocation does not change the answer"))
ISSUANCE = Question(
    "issuance_in_history", "The supplied audit log segment records the issuance of both certificates of this delegation",
    "the trust authority's signed audit log", ("audit", "delegation"),
    ("Covers the supplied segment only",))
DECISION_RECORD = Question(
    "decision_record", "The bank's signed record is a complete, consistent account of the policy decision that accepted this payment",
    "the bank agent's signature over its own and the policy engine's report", ("decision_evidence", "receipt.decision_evidence_hash"),
    ("The policy was not evaluated again", "The model and prompt are the orchestrator's claim, not proof of what ran"))
RECORDED_PAID = Question(
    "recorded_paid", "The bank agent's receipt records this payment as paid",
    "the bank agent's signature", ("receipt.status",),
    ("This is what the receipt says, not the external bank's ledger", "A newer receipt may exist"))
BANK_CONFIRMED = Question(
    "bank_confirmed_paid", "The external bank signed that this payment, by its references, amount and currency, was completed",
    "the external bank's signature", ("bank_response", "receipt.end_to_end_id"),
    ("This is the bank's statement at that time, not its ledger", "A bank that does not sign its answers leaves this open",
     "The bank agent chose which answer to keep"))
LEDGER_PAID = Question(
    "bank_ledger_paid", "The money moved at the external bank", "no evidence of this kind exists in a bundle", (),
    ("Only the external bank's own books can answer this; receipts and signed responses are statements",))
USER_UNDERSTOOD = Question(
    "user_understood", "The user read and understood the amount and the payee", "no evidence of this kind exists in a bundle", (),
    ("A signed approval shows what the gateway recorded, not what a person understood",))
HISTORY_EXTENDS = Question(
    "retained_history_extends", "The newer audit log contains the whole older one, unchanged",
    "the trust authority's two signed tree heads", ("old checkpoint", "new checkpoint", "proof"),
    ("Compares these two heads only; others may have been shown a different log",))


def _answer(q: Question, contrary: list[str], missing: list[str], positive: str, **details: Any) -> Answer:
    if contrary:
        return Answer(q, CONTRADICTED, contrary, details)
    if missing:
        return Answer(q, UNDETERMINED, missing, details)
    return Answer(q, SETTLED, [positive], details)


def _text(v: Any) -> bool:
    return isinstance(v, str) and v != ""


def _number(v: Any) -> bool:
    return type(v) is int


def _compare(claims: dict, expected: dict[str, Any], who: str) -> tuple[list[str], list[str]]:
    """Differing and missing claims; a value counts only if both sides are there with the right type."""
    differ, missing = [], []
    for name, want in expected.items():
        ok = _number if type(want) is int else _text
        if not ok(claims.get(name)) or not ok(want):
            missing.append(f"{who}_{name}_missing")
        elif claims[name] != want:
            differ.append(f"{who}_{name}_differs")
    return differ, missing


def _receipt_binding(f: Facts) -> tuple[list[str], list[str]]:
    if f.receipt_signed is None:
        return [], ["receipt_not_authenticated"]
    return _compare(f.receipt_signed, {"jti": f.payment_id, "intent_hash": f.intent_hash, "sub": f.subject, "accepted_at": f.accepted_at,
                                       "delegation_serial": f.serials[0] if f.serials else None}, "receipt")


def _unbound(f: Facts) -> list[str]:
    """Why the receipt cannot be used as a statement about this payment."""
    differ, missing = _receipt_binding(f)
    return differ + missing or ([] if f.receipt_valid else ["receipt_invalid"])


def _assertion_binding(f: Facts) -> tuple[list[str], list[str]]:
    receipt = f.receipt_signed or {}
    if not f.assertion_present:
        return [], ["approval_missing"] if receipt.get("approval_jti") is not None else []
    if f.assertion_signed is None:
        return [], ["approval_not_authenticated"]
    return _compare(f.assertion_signed, {"intent_hash": f.intent_hash, "sub": f.subject, "jti": receipt.get("approval_jti")}, "approval")


def records_bound(f: Facts) -> Answer:
    differ, missing = _receipt_binding(f)
    d, m = _assertion_binding(f)
    differ, missing = differ + d, missing + m
    if not missing and not f.receipt_valid:
        missing.append("receipt_invalid")
    if f.chain_claims is None:
        missing.append("delegation_not_authenticated")
    elif f.chain_claims.get("sub") != f.subject:
        differ.append("delegation_sub_differs")
    if f.version >= 3 and f.decision != "valid":
        missing.append("decision_record_" + f.decision)
    return _answer(RECORDS_BOUND, differ, missing, "all_records_agree")


def gateway_approval(f: Facts) -> Answer:
    if not f.assertion_present:
        return _answer(GATEWAY_APPROVAL, [], ["approval_missing"], "")
    unbound = _unbound(f)
    if f.assertion_signed is None or unbound:
        return _answer(GATEWAY_APPROVAL, [], unbound or ["approval_not_authenticated"], "")
    a = f.assertion_signed
    contrary, missing = _assertion_binding(f)
    if not _text(a.get("decision")):
        missing.append("approval_decision_missing")
    elif a["decision"] == "rejected":
        if not contrary and not missing:
            contrary.append("gateway_recorded_rejected")
    elif a["decision"] != "approved":
        missing.append("approval_decision_unrecognized")
    if not _number(a.get("iat")) or not _number(a.get("exp")):
        missing.append("approval_time_missing")
    elif a["iat"] > a["exp"]:
        missing.append("approval_time_invalid")
    elif not a["iat"] - LEEWAY <= f.accepted_at <= a["exp"] + LEEWAY:
        contrary.append("approval_not_valid_at_acceptance")
    # A signed rejection without the fields needed to bind it at acceptance proves no contrary fact here.
    if missing:
        return _answer(GATEWAY_APPROVAL, [], missing, "")
    return _answer(GATEWAY_APPROVAL, contrary, [], "approved_and_bound")


def _log_gaps(f: Facts) -> list[str]:
    """Why the audit segment cannot answer a question about the time of acceptance."""
    gaps = _unbound(f)
    if f.chain_claims is None:
        gaps.append("delegation_not_authenticated")
    if not f.audit_anchored:
        gaps.append("audit_not_authenticated")
    elif not f.audit_covers:
        gaps.append("audit_does_not_reach_acceptance")
    return gaps


def _agents(f: Facts) -> list[str]:
    return f.serials[:-1]


def _not_logged(f: Facts) -> bool:
    return len(_agents(f)) != 2 or not set(_agents(f)) <= f.issued


def delegated_authority(f: Facts) -> Answer:
    missing = _log_gaps(f)
    reason = f.delegation_reason
    if not missing and reason in SEMANTIC:
        return _answer(DELEGATED_AUTHORITY, [str(reason)], [], "")
    if reason != "":
        missing.append(reason or "delegation_not_checked")
    if _not_logged(f):
        missing.append("issuance_not_logged")
    return _answer(DELEGATED_AUTHORITY, [], missing, "delegation_allows_payment")


def unrevoked(f: Facts) -> Answer:
    # A revocation in the authenticated part of the log counts even if the segment is cut short.
    gaps = [g for g in _log_gaps(f) if g != "audit_does_not_reach_acceptance"]
    if not gaps and f.revoked:
        return _answer(UNREVOKED, ["revoked_at_or_before_acceptance"], [], "", revoked_serials=sorted(f.revoked))
    missing = _log_gaps(f)
    if f.revoked is None:
        missing.append("revocations_not_readable")
    if _not_logged(f):
        missing.append("issuance_not_logged")
    return _answer(UNREVOKED, [], missing, "no_revocation_in_segment")


def issuance(f: Facts) -> Answer:
    missing = _log_gaps(f)
    if len(_agents(f)) != 2:
        missing.append("delegation_not_authenticated")
    contrary = ["issuance_not_logged"] if not missing and _not_logged(f) else []
    return _answer(ISSUANCE, contrary, missing, "both_issuances_logged")


def decision_record(f: Facts) -> Answer:
    if f.decision == "absent":
        return _answer(DECISION_RECORD, [], ["decision_record_missing" if f.version >= 3 else "bundle_version_has_no_decision_record"], "")
    missing = _unbound(f)
    if f.decision == "unbound" or f.decision_record is None:
        missing.append("decision_record_not_bound_to_receipt")
    if missing:
        return _answer(DECISION_RECORD, [], missing, "")
    r = f.decision_record or {}
    details = {"policy_hash": r.get("policy_hash"), "evaluated_at": r.get("evaluated_at"), "extraction_claim": r.get("extraction_claim")}
    return _answer(DECISION_RECORD, ["decision_record_inconsistent"] if f.decision != "valid" else [], [], "accepting_decision_recorded", **details)


def recorded_paid(f: Facts) -> Answer:
    missing = _unbound(f)
    if missing:
        return _answer(RECORDED_PAID, [], missing, "")
    r = f.receipt_signed or {}
    status = r.get("status")
    operator = r.get("resolved_by") == "operator"
    details = {"receipt_status": status, "stated_by": "operator" if operator else "bank_agent",
               "receipt_issued_at": r["iat"] if _number(r.get("iat")) else None}
    if operator:
        details["bank_reference"] = r.get("bank_reference")
    if status in ("failed", "rejected"):
        return _answer(RECORDED_PAID, [f"receipt_{status}"], [], "", **details)
    return _answer(RECORDED_PAID, [], [] if status == "settled" else ["receipt_unresolved"], "receipt_settled", **details)


def bank_confirmed(f: Facts) -> Answer:
    if f.bank_response == "absent":
        return _answer(BANK_CONFIRMED, [], ["bank_response_missing"], "")
    missing = [] if f.bank_response == "bound" else ["bank_response_" + f.bank_response]
    missing += _unbound(f)
    if missing or f.bank_statement is None:
        return _answer(BANK_CONFIRMED, [], missing or ["bank_response_unbound"], "")
    contrary = ["bank_rejected_payment"] if f.bank_statement["bank_status"] == "Rejected" else []
    return _answer(BANK_CONFIRMED, contrary, [], "bank_completed_payment", **f.bank_statement)


def answers(f: Facts) -> list[Answer]:
    """One answer per question, always in the same order."""
    checked = ((RECORDS_BOUND, records_bound), (GATEWAY_APPROVAL, gateway_approval), (DELEGATED_AUTHORITY, delegated_authority),
               (UNREVOKED, unrevoked), (ISSUANCE, issuance), (DECISION_RECORD, decision_record), (RECORDED_PAID, recorded_paid),
               (BANK_CONFIRMED, bank_confirmed))
    out = [_answer(q, [], ["bundle_malformed"], "") if f.version == 0 else rule(f) for q, rule in checked]
    return [*out, _answer(LEDGER_PAID, [], ["external_ledger_evidence_unavailable"], ""),
            _answer(USER_UNDERSTOOD, [], ["comprehension_evidence_unavailable"], "")]


def history_extends(old: dict | None, new: dict | None, verified: bool) -> Answer:
    """old and new are authenticated tree heads. A path that does not verify proves nothing by itself."""
    if old is None or new is None:
        return _answer(HISTORY_EXTENDS, [], ["tree_head_not_authenticated"], "")
    details = {"old_tree_size": old["tree_size"], "new_tree_size": new["tree_size"]}
    if old["tree_size"] == new["tree_size"] and old["root_hash"] != new["root_hash"]:
        return _answer(HISTORY_EXTENDS, ["two_roots_for_one_size"], [], "", **details)
    return _answer(HISTORY_EXTENDS, [], [] if verified else ["consistency_not_proven"], "consistency_proven", **details)
