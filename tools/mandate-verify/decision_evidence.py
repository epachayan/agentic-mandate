"""Offline integrity checks for the D36 acceptance record (evidence bundle versions 3 and 4)."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from decision_canonical import canonical, digest

HASH = re.compile(r"[A-Za-z0-9_-]{43}\Z", re.ASCII)
RECORD = {"version", "payment_id", "subject", "intent_hash", "accepted_at", "query_path", "policy_hash",
          "inventory", "provenance", "decision_id", "input", "input_hash", "evaluated_at", "decision",
          "commit_checks", "extraction_claim"}


MANDATE = ("status", "currency", "max_individual_minor", "period_limit_minor", "period_spent_minor")
# Required members by object. `valid_to`, `delegation` and some delegation claims are optional.
REQUIRED: dict[str, tuple[str, ...]] = {
    "": tuple(sorted(RECORD)),
    "provenance": ("version", "bundles"),
    "provenance.bundles": ("mandate",),
    "provenance.bundles.mandate": ("revision",),
    "input": ("now", "actor", "subject", "scopes", "intent", "payee", "mandate", "approval"),
    "input.actor": ("client_id",),
    "input.intent": ("amount_minor", "currency", "payee_id"),
    "input.payee": ("registered", "status", "prior_payments"),
    "input.mandate": MANDATE,
    "input.approval": ("present", "valid"),
    "input.delegation": ("mode", "present", "valid", "revoked", "scopes", "max_amount_minor"),
    "decision": ("allow", "require_approval", "reasons"),
    "commit_checks": ("accepted", "mandate"),
    "commit_checks.mandate": MANDATE,
    "extraction_claim": ("source", "availability"),
}
CLAIM = {"supplied": ("configured_model", "reported_model", "provider_request_id", "prompt_hash"),
         "unavailable": ("reason",)}


def _absent(record: dict) -> str | None:
    """The first required member that is not there. A value of the wrong type is a mismatch, not absent."""
    for path, members in REQUIRED.items():
        value: Any = record
        for step in filter(None, path.split(".")):
            value = value.get(step) if isinstance(value, dict) else None
        if path == "extraction_claim" and isinstance(value, dict):
            availability = value.get("availability")
            members += CLAIM.get(availability, ()) if isinstance(availability, str) else ()
        if isinstance(value, dict):
            for member in members:
                if member not in value:
                    return f"{path}.{member}".lstrip(".")
    for index, item in enumerate(record["inventory"] if isinstance(record["inventory"], list) else []):
        for member in ("path", "sha256"):
            if isinstance(item, dict) and member not in item:
                return f"inventory[{index}].{member}"
    return None


def _need(value: Any, condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _hash(value: Any) -> bool:
    return isinstance(value, str) and HASH.fullmatch(value) is not None


def _integer(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 9_007_199_254_740_991


def check(bundle: dict, receipt: dict, report: Any) -> None:
    """Append distinct missing or mismatched decision-evidence failures."""
    version = bundle["version"]
    claims = ("decision_evidence_version", "decision_evidence_hash")
    if version < 3:
        if "decision_evidence" in bundle or any(key in receipt for key in claims):
            report.fail("decision_evidence_mismatch", "new receipt claims require a version 3 or 4 bundle")
        return
    record = bundle.get("decision_evidence")
    if not isinstance(record, dict) or not all(key in receipt for key in claims):
        report.fail("decision_evidence_missing", "versions 3 and 4 need the record and both signed receipt claims")
        return
    report.facts.decision = "unbound"
    absent = _absent(record)
    if absent is not None:
        report.fail("decision_evidence_missing", "the record has no " + absent)
        return
    try:
        _need(record, set(record) == RECORD and type(record["version"]) is int and record["version"] == 1, "record fields or version")
        _need(receipt, type(receipt["decision_evidence_version"]) is int and receipt["decision_evidence_version"] == 1 and _hash(receipt["decision_evidence_hash"]), "receipt claims")
        _need(record, digest(record) == receipt["decision_evidence_hash"], "receipt digest")
        # From here on the bank signed what the record says, so a problem below is the record's own.
        report.facts.decision, report.facts.decision_record = "inconsistent", record
        _need(record, record["payment_id"] == bundle["payment_id"] and record["subject"] == bundle["intent"]["subject"]
              and record["intent_hash"] == receipt.get("intent_hash") and record["accepted_at"] == bundle["accepted_at"],
              "acceptance identity")
        _need(record, record["query_path"] == "v1/data/mandate/payments/decision", "query path")
        inventory = record["inventory"]
        _need(inventory, isinstance(inventory, list) and len(inventory) == 2 and
              all(isinstance(item, dict) and set(item) == {"path", "sha256"} and _hash(item["sha256"]) for item in inventory)
              and [item["path"] for item in inventory] == ["data.json", "payments.rego"], "inventory")
        _need(record, _hash(record["policy_hash"]) and digest(inventory) == record["policy_hash"], "inventory hash")
        provenance = record["provenance"]
        _need(provenance, isinstance(provenance, dict) and provenance.get("version") == "1.10.1" and
              isinstance(provenance.get("bundles"), dict) and set(provenance["bundles"]) == {"mandate"} and
              isinstance(provenance["bundles"]["mandate"], dict) and
              provenance["bundles"]["mandate"].get("revision") == record["policy_hash"], "OPA provenance")
        _need(record, record["decision_id"] is None or isinstance(record["decision_id"], str), "decision id")
        input_doc = record["input"]
        _need(input_doc, isinstance(input_doc, dict) and _hash(record["input_hash"]) and
              digest(input_doc) == record["input_hash"], "policy input hash")
        _need(input_doc, set(input_doc) in ({"now", "actor", "subject", "scopes", "intent", "payee", "mandate", "approval"},
                                       {"now", "actor", "subject", "scopes", "intent", "payee", "mandate", "approval", "delegation"})
              and input_doc["subject"] == bundle["intent"]["subject"] and
              isinstance(input_doc["actor"], dict) and set(input_doc["actor"]) == {"client_id"} and
              isinstance(input_doc["actor"]["client_id"], str) and
              isinstance(input_doc["scopes"], list) and all(isinstance(x, str) for x in input_doc["scopes"]) and
              input_doc["now"] == record["evaluated_at"], "policy input identity or fields")
        _need(input_doc, isinstance(input_doc["now"], str) and
              datetime.fromisoformat(input_doc["now"].replace("Z", "+00:00")).tzinfo is not None,
              "policy input evaluation time")
        payee = input_doc["payee"]
        _need(payee, isinstance(payee, dict) and set(payee) == {"registered", "status", "prior_payments"} and
              type(payee["registered"]) is bool and isinstance(payee["status"], str) and
              _integer(payee["prior_payments"]), "policy input payee")
        prior_mandate = input_doc["mandate"]
        _need(prior_mandate, isinstance(prior_mandate, dict) and set(prior_mandate) in (
              {"status", "currency", "max_individual_minor", "period_limit_minor", "period_spent_minor"},
              {"status", "currency", "max_individual_minor", "period_limit_minor", "period_spent_minor", "valid_to"}) and
              isinstance(prior_mandate["status"], str) and isinstance(prior_mandate["currency"], str) and
              all(_integer(prior_mandate[key]) for key in ("max_individual_minor", "period_limit_minor", "period_spent_minor")) and
              ("valid_to" not in prior_mandate or isinstance(prior_mandate["valid_to"], str)), "policy input mandate")
        if "delegation" in input_doc:
            delegation = input_doc["delegation"]
            required = {"mode", "present", "valid", "revoked", "scopes", "max_amount_minor"}
            _need(delegation, isinstance(delegation, dict) and required <= set(delegation) and
                  set(delegation) <= required | {"reason", "kind", "payee_id", "currency"} and
                  isinstance(delegation["mode"], str) and all(type(delegation[k]) is bool for k in ("present", "valid", "revoked")) and
                  isinstance(delegation["scopes"], list) and all(isinstance(x, str) for x in delegation["scopes"]) and
                  _integer(delegation["max_amount_minor"]) and
                  all(isinstance(delegation[k], str) for k in set(delegation) - required), "policy input delegation")
        policy_intent = input_doc["intent"]
        amount = bundle["intent"]["amount"]
        whole, point, fraction = amount.partition(".")
        _need(policy_intent, point == "." and len(fraction) == 2 and whole.isdigit() and fraction.isdigit() and
              isinstance(policy_intent, dict) and set(policy_intent) == {"amount_minor", "currency", "payee_id"} and
              policy_intent == {"amount_minor": int(whole) * 100 + int(fraction), "currency": bundle["intent"]["currency"],
                                "payee_id": bundle["intent"]["payee_id"]}, "policy input intent")
        decision = record["decision"]
        _need(decision, isinstance(decision, dict) and set(decision) == {"allow", "require_approval", "reasons"} and
              decision["allow"] is True and type(decision["require_approval"]) is bool and
              isinstance(decision["reasons"], list) and all(isinstance(x, str) for x in decision["reasons"]), "accepting decision")
        approval = input_doc["approval"]
        _need(approval, isinstance(approval, dict) and set(approval) == {"present", "valid"} and
              type(approval["present"]) is bool and type(approval["valid"]) is bool and
              (not decision["require_approval"] or (approval == {"present": True, "valid": True} and
               isinstance(receipt.get("approval_jti"), str))), "approval flags")
        checks = record["commit_checks"]
        _need(checks, isinstance(checks, dict) and set(checks) == {"accepted", "mandate"} and checks["accepted"] is True and
              isinstance(checks["mandate"], dict), "commit checks")
        mandate = checks["mandate"]
        _need(mandate, set(mandate) in ({"status", "currency", "max_individual_minor", "period_limit_minor", "period_spent_minor"},
                                      {"status", "currency", "max_individual_minor", "period_limit_minor", "period_spent_minor", "valid_to"})
              and mandate["status"] == "authorised" and mandate["currency"] == policy_intent["currency"] and
              all(_integer(mandate[key]) for key in ("max_individual_minor", "period_limit_minor", "period_spent_minor")) and
              policy_intent["amount_minor"] <= mandate["max_individual_minor"] and
              mandate["period_spent_minor"] + policy_intent["amount_minor"] <= mandate["period_limit_minor"], "locked mandate checks")
        if "valid_to" in mandate:
            expiry = datetime.fromisoformat(mandate["valid_to"].replace("Z", "+00:00"))
            _need(mandate, bundle["accepted_at"] < expiry.astimezone(UTC).timestamp(), "locked mandate expiry")
        claim = record["extraction_claim"]
        _need(claim, isinstance(claim, dict) and claim.get("source") == "orchestrator_claim", "extraction claim source")
        if claim.get("availability") == "unavailable":
            _need(claim, set(claim) == {"source", "availability", "reason"} and
                  claim["reason"] in ("not_supplied", "legacy_checkpoint"), "unavailable claim")
            report.notes.append("extraction metadata unavailable: " + claim["reason"])
        else:
            _need(claim, claim.get("availability") == "supplied" and
                  set(claim) == {"source", "availability", "configured_model", "reported_model", "provider_request_id", "prompt_hash"} and
                  isinstance(claim["configured_model"], str) and 0 < len(claim["configured_model"]) <= 200 and
                  _hash(claim["prompt_hash"]) and all(claim[key] is None or (isinstance(claim[key], str) and
                  0 < len(claim[key]) <= 200) for key in ("reported_model", "provider_request_id")), "supplied claim")
        canonical(record)  # reject unsafe integers and invalid Unicode recursively
        report.facts.decision = "valid"
        report.ok("decision evidence bound to the receipt and pinned policy identity")
    except (ValueError, KeyError, TypeError, OverflowError) as error:
        report.fail("decision_evidence_mismatch", str(error))
