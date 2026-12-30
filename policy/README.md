# Payment policy

Rego policy evaluated by the bank agent's OPA sidecar for every payment evaluation and submission.
It is the single decision point for whether a payment is allowed, denied, or needs a human
approval. Any OPA error is treated as a hard deny.

| File | Purpose |
|---|---|
| `payments.rego` | the policy: `data.mandate.payments` → `{allow, require_approval, reasons[]}` |
| `payments_test.rego` | 41 tests; CI requires ≥ 95 % coverage |
| `release/` | the bundle that OPA loads, its inventory and the pins the bank agent checks (ADR D36). After a rule or data change run `python tools/build_policy_bundle.py`; CI runs it with `--check` |
| `data/mandate_config.json` | operator configuration (allowed agents and currencies, auto-approve limit, period-usage alert ratio) |

## Test

```sh
opa fmt --fail policy
opa check --strict policy/payments.rego policy/payments_test.rego
opa test -v --coverage --threshold 95 policy/payments.rego policy/payments_test.rego
```

## Decisions

**Hard denials** (an approval cannot override): `malformed_input` (a field the rules read is
missing or has the wrong type; `mandate.valid_to` may be absent), `agent_not_allowed`, `missing_scope`,
`currency_not_allowed`, `invalid_amount`, `payee_not_registered`, `payee_inactive`,
`mandate_inactive`, `mandate_currency_mismatch`, `mandate_expired`, `exceeds_individual_limit`,
`exceeds_period_limit`.

**Approval required**: `above_auto_approve_limit` (> ₹2,000 by default), `first_payment_to_payee`,
`high_period_usage` (> 80 % of the period limit after this payment).

The input document is described in `docs/design.md` §7.4.
