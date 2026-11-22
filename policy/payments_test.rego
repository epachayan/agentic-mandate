package mandate.payments_test

import data.mandate.payments
import rego.v1

base := {
	"now": "2026-11-07T10:00:00Z",
	"actor": {"client_id": "mandate-agent"},
	"subject": "user-1",
	"scopes": ["payments:initiate"],
	"intent": {"amount_minor": 145000, "currency": "INR", "payee_id": "payee-1"},
	"payee": {"registered": true, "status": "active", "prior_payments": 4},
	"mandate": {
		"status": "authorised", "currency": "INR",
		"max_individual_minor": 1000000, "period_limit_minor": 5000000, "period_spent_minor": 0,
		"valid_to": "2027-11-07T00:00:00Z",
	},
	"approval": {"present": false, "valid": false},
}

with_patch(p) := object.union(base, p)

test_small_payment_to_known_payee_is_allowed if {
	payments.decision == {"allow": true, "require_approval": false, "reasons": []} with input as base
}

test_above_auto_limit_requires_approval if {
	d := payments.decision with input as with_patch({"intent": {"amount_minor": 250000, "currency": "INR", "payee_id": "payee-1"}})
	d == {"allow": false, "require_approval": true, "reasons": ["above_auto_approve_limit"]}
}

test_valid_approval_unlocks if {
	d := payments.decision with input as with_patch({
		"intent": {"amount_minor": 250000, "currency": "INR", "payee_id": "payee-1"},
		"approval": {"present": true, "valid": true},
	})
	d.allow
	d.require_approval
}

test_invalid_approval_does_not_unlock if {
	d := payments.decision with input as with_patch({
		"intent": {"amount_minor": 250000, "currency": "INR", "payee_id": "payee-1"},
		"approval": {"present": true, "valid": false},
	})
	not d.allow
	d.require_approval
}

test_first_payment_to_payee_requires_approval_even_if_small if {
	d := payments.decision with input as with_patch({"payee": {"registered": true, "status": "active", "prior_payments": 0}})
	d.reasons == ["first_payment_to_payee"]
	not d.allow
}

test_unregistered_payee_is_hard_deny_even_with_approval if {
	d := payments.decision with input as with_patch({
		"payee": {"registered": false, "status": "", "prior_payments": 0},
		"approval": {"present": true, "valid": true},
	})
	not d.allow
	not d.require_approval
	"payee_not_registered" in d.reasons
}

test_individual_limit_is_hard_deny if {
	d := payments.decision with input as with_patch({"intent": {"amount_minor": 1000001, "currency": "INR", "payee_id": "payee-1"}, "approval": {"present": true, "valid": true}})
	d == {"allow": false, "require_approval": false, "reasons": ["exceeds_individual_limit"]}
}

test_period_limit_counts_existing_spend if {
	m := object.union(base.mandate, {"period_spent_minor": 4900000})
	d := payments.decision with input as with_patch({"mandate": m})
	d.reasons == ["exceeds_period_limit"]
}

test_high_usage_requires_approval if {
	m := object.union(base.mandate, {"period_spent_minor": 3900000})
	d := payments.decision with input as with_patch({"mandate": m})
	d == {"allow": false, "require_approval": true, "reasons": ["high_period_usage"]}
}

test_wrong_agent_denied if {
	d := payments.decision with input as with_patch({"actor": {"client_id": "some-other-client"}})
	d.reasons == ["agent_not_allowed"]
}

test_missing_scope_denied if {
	d := payments.decision with input as with_patch({"scopes": ["payees:read"]})
	d.reasons == ["missing_scope"]
}

test_currency_and_mandate_mismatch if {
	d := payments.decision with input as with_patch({"intent": {"amount_minor": 100, "currency": "USD", "payee_id": "payee-1"}})
	d.reasons == ["currency_not_allowed", "mandate_currency_mismatch"]
}

test_expired_mandate if {
	m := object.union(base.mandate, {"valid_to": "2026-11-01T00:00:00Z"})
	d := payments.decision with input as with_patch({"mandate": m})
	d.reasons == ["mandate_expired"]
}

test_revoked_mandate if {
	m := object.union(base.mandate, {"status": "revoked"})
	d := payments.decision with input as with_patch({"mandate": m})
	d.reasons == ["mandate_inactive"]
}

test_zero_amount if {
	d := payments.decision with input as with_patch({"intent": {"amount_minor": 0, "currency": "INR", "payee_id": "payee-1"}})
	"invalid_amount" in d.reasons
	not d.allow
}

test_config_override_from_data if {
	d := payments.decision with input as with_patch({"intent": {"amount_minor": 250000, "currency": "INR", "payee_id": "payee-1"}})
		with data.mandate_config as {"auto_approve_limit_minor": {"INR": 300000}}
	d == {"allow": true, "require_approval": false, "reasons": []}
}

test_empty_input_is_denied if {
	d := payments.decision with input as {}
	not d.allow
}

# ---- agent delegation ---------------------------------------------------------------------

good_delegation := {
	"mode": "enforce", "present": true, "valid": true, "revoked": false, "kind": "payment",
	"scopes": ["payments:initiate"], "payee_id": "payee-1", "currency": "INR", "max_amount_minor": 145000,
}

with_delegation(patch) := with_patch({"delegation": object.union(good_delegation, patch)})

hard_deny(d, reason) if {
	not d.allow
	not d.require_approval
	reason in d.reasons
}

test_valid_delegation_in_enforce_allows if {
	payments.decision == {"allow": true, "require_approval": false, "reasons": []} with input as with_delegation({})
}

test_delegation_missing_in_enforce if {
	d := payments.decision with input as with_patch({"delegation": {"mode": "enforce", "present": false}})
	hard_deny(d, "delegation_missing")
}

test_delegation_invalid if {
	d := payments.decision with input as with_delegation({"valid": false, "reason": "bad_signature"})
	hard_deny(d, "delegation_invalid")
	not "delegation_revoked" in d.reasons
}

test_delegation_revoked if {
	d := payments.decision with input as with_delegation({"valid": false, "revoked": true})
	hard_deny(d, "delegation_revoked")
	not "delegation_invalid" in d.reasons
}

test_scope_exceeds_delegation_without_scope if {
	d := payments.decision with input as with_delegation({"scopes": ["payees:read"]})
	hard_deny(d, "scope_exceeds_delegation")
}

test_scope_exceeds_delegation_run_kind if {
	d := payments.decision with input as with_delegation({"kind": "run"})
	hard_deny(d, "scope_exceeds_delegation")
}

test_amount_exceeds_delegation if {
	d := payments.decision with input as with_delegation({"max_amount_minor": 144999})
	hard_deny(d, "amount_exceeds_delegation")
}

test_amount_equal_to_ceiling_is_allowed if {
	d := payments.decision with input as with_delegation({"max_amount_minor": 145000})
	d.allow
}

test_payee_mismatch_delegation if {
	d := payments.decision with input as with_delegation({"payee_id": "payee-2"})
	hard_deny(d, "payee_mismatch_delegation")
}

test_currency_mismatch_delegation if {
	d := payments.decision with input as with_delegation({"currency": "USD"})
	hard_deny(d, "currency_mismatch_delegation")
}

test_delegation_denial_cannot_be_approved_away if {
	d := payments.decision with input as with_patch({
		"delegation": object.union(good_delegation, {"payee_id": "payee-2"}),
		"approval": {"present": true, "valid": true},
	})
	hard_deny(d, "payee_mismatch_delegation")
}

test_observe_mode_never_denies if {
	d := payments.decision with input as with_patch({"delegation": {"mode": "observe", "present": false}})
	d == {"allow": true, "require_approval": false, "reasons": []}
}

test_observe_mode_ignores_bad_delegation if {
	d := payments.decision with input as with_patch({"delegation": object.union(good_delegation, {"mode": "observe", "payee_id": "payee-2"})})
	d.allow
}

test_mode_in_data_config_is_ignored if {
	d := payments.decision with input as base with data.mandate_config as {"delegation_mode": "enforce"}
	d.allow
}
