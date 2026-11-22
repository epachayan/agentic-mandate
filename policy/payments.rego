# Payment authorisation policy. Evaluated by the bank agent's OPA sidecar for every evaluate and
# submit call; the bank agent fails closed if OPA is unreachable or returns no decision.
#
# Query: POST /v1/data/mandate/payments/decision
# Operator overrides: data document at data.mandate_config (see data/mandate_config.json).
# Output: {"allow": bool, "require_approval": bool, "reasons": [string]}
#   allow=false, require_approval=false -> hard deny, an approval cannot fix it
#   allow=false, require_approval=true  -> allowed once a valid approval assertion is attached
#   allow=true                          -> execute
package mandate.payments

import rego.v1

config := object.union(
	{
		"allowed_agents": ["mandate-agent"],
		"allowed_currencies": ["INR"],
		"auto_approve_limit_minor": {"INR": 200000},
		"period_usage_alert_ratio": 0.8,
	},
	overrides,
)

default overrides := {}

overrides := data.mandate_config if data.mandate_config

required_scope := "payments:initiate"

# ---- input shape (fail closed) ------------------------------------------------------------
# A comparison against a missing field is undefined in Rego, so a deny written as
# `input.x != "y"` silently does not fire when x is absent. Every field a rule below reads must
# therefore be present with the right type, or the request is denied as malformed_input.
# mandate.valid_to is optional: the bank omits it for an open-ended mandate.

deny contains "malformed_input" if not well_formed

well_formed if {
	is_rfc3339(input.now)
	is_string(input.actor.client_id)
	is_array(input.scopes)
	is_number(input.intent.amount_minor)
	is_string(input.intent.currency)
	is_string(input.intent.payee_id)
	is_boolean(input.payee.registered)
	is_string(input.payee.status)
	is_number(input.payee.prior_payments)
	is_string(input.mandate.status)
	is_string(input.mandate.currency)
	is_number(input.mandate.max_individual_minor)
	is_number(input.mandate.period_limit_minor)
	is_number(input.mandate.period_spent_minor)
	valid_to_well_formed
	is_boolean(input.approval.present)
	is_boolean(input.approval.valid)
	delegation_well_formed
}

# A builtin error makes the expression undefined, so an unparseable time is not well formed.
is_rfc3339(x) if {
	is_string(x)
	time.parse_rfc3339_ns(x)
}

valid_to_well_formed if {
	is_object(input.mandate)
	not "valid_to" in object.keys(input.mandate)
}

valid_to_well_formed if is_rfc3339(input.mandate.valid_to)

# Only a delegation that the rules below will read needs its claims.
delegation_well_formed if not delegation_valid

delegation_well_formed if {
	delegation_valid
	is_array(input.delegation.scopes)
	is_string(input.delegation.kind)
	input.delegation.kind != "payment"
}

delegation_well_formed if {
	delegation_valid
	is_array(input.delegation.scopes)
	input.delegation.kind == "payment"
	is_string(input.delegation.payee_id)
	is_string(input.delegation.currency)
	is_number(input.delegation.max_amount_minor)
}

# ---- hard denials -------------------------------------------------------------------------

deny contains "agent_not_allowed" if not input.actor.client_id in config.allowed_agents

deny contains "missing_scope" if not required_scope in input.scopes

deny contains "currency_not_allowed" if not input.intent.currency in config.allowed_currencies

deny contains "invalid_amount" if not input.intent.amount_minor > 0

deny contains "payee_not_registered" if not input.payee.registered

deny contains "payee_inactive" if {
	input.payee.registered
	input.payee.status != "active"
}

deny contains "mandate_inactive" if input.mandate.status != "authorised"

deny contains "mandate_currency_mismatch" if input.mandate.currency != input.intent.currency

deny contains "mandate_expired" if {
	input.mandate.valid_to
	time.parse_rfc3339_ns(input.now) >= time.parse_rfc3339_ns(input.mandate.valid_to)
}

deny contains "exceeds_individual_limit" if input.intent.amount_minor > input.mandate.max_individual_minor

deny contains "exceeds_period_limit" if {
	input.mandate.period_spent_minor + input.intent.amount_minor > input.mandate.period_limit_minor
}

# ---- agent delegation (contracts/delegation.md, ADR D22) ----------------------------------
# The bank agent verifies the Mandate-Delegation chain (rules R1 to R10) and passes the result in
# input.delegation; rule R11 (scope, kind, payee, currency, amount) is decided here, beside the
# money. Active only when the bank's DELEGATION_MODE, passed as input.delegation.mode, is
# "enforce". None of these can be approved away. Inputs without a delegation object keep the old
# behaviour.

delegation_enforced if input.delegation.mode == "enforce"

delegation_valid if {
	delegation_enforced
	input.delegation.present
	input.delegation.valid
}

deny contains "delegation_missing" if {
	delegation_enforced
	not input.delegation.present
}

deny contains "delegation_revoked" if {
	delegation_enforced
	input.delegation.present
	input.delegation.revoked
}

deny contains "delegation_invalid" if {
	delegation_enforced
	input.delegation.present
	not input.delegation.valid
	not input.delegation.revoked
}

deny contains "scope_exceeds_delegation" if {
	delegation_valid
	not required_scope in input.delegation.scopes
}

deny contains "scope_exceeds_delegation" if {
	delegation_valid
	input.delegation.kind != "payment"
}

deny contains "amount_exceeds_delegation" if {
	delegation_valid
	input.intent.amount_minor > input.delegation.max_amount_minor
}

deny contains "payee_mismatch_delegation" if {
	delegation_valid
	input.intent.payee_id != input.delegation.payee_id
}

deny contains "currency_mismatch_delegation" if {
	delegation_valid
	input.intent.currency != input.delegation.currency
}

# ---- conditions that need a human approval ----------------------------------------------

needs_approval contains "above_auto_approve_limit" if {
	limit := object.get(config.auto_approve_limit_minor, input.intent.currency, 0)
	input.intent.amount_minor > limit
}

needs_approval contains "first_payment_to_payee" if input.payee.prior_payments == 0

needs_approval contains "high_period_usage" if {
	input.mandate.period_limit_minor > 0
	used := input.mandate.period_spent_minor + input.intent.amount_minor
	used / input.mandate.period_limit_minor > config.period_usage_alert_ratio
}

approval_satisfied if {
	input.approval.present
	input.approval.valid
}

# ---- decision -----------------------------------------------------------------------------

default decision := {"allow": false, "require_approval": false, "reasons": ["no_decision"]}

decision := {"allow": false, "require_approval": false, "reasons": sort([r | some r in deny])} if {
	count(deny) > 0
}

decision := {"allow": false, "require_approval": true, "reasons": sort([r | some r in needs_approval])} if {
	count(deny) == 0
	count(needs_approval) > 0
	not approval_satisfied
}

decision := {"allow": true, "require_approval": count(needs_approval) > 0, "reasons": sort([r | some r in needs_approval])} if {
	count(deny) == 0
	count(needs_approval) == 0
}

decision := {"allow": true, "require_approval": true, "reasons": sort([r | some r in needs_approval])} if {
	count(deny) == 0
	count(needs_approval) > 0
	approval_satisfied
}
