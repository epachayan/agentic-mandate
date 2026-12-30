# Internal HTTP APIs

All `/v1` endpoints are on SPIFFE mTLS listeners and need a bearer token for the service's
audience with the listed scope (`contracts/tokens.md`). Errors are RFC 9457 problem details with
`type` `https://errors.mandate.internal/<kind>`. Mutations take an idempotency key.

## Gateway (`:8443`, callers: orchestrator; bank-agent for JWKS only)

| Method & path | Scope | Notes |
|---|---|---|
| `POST /v1/approvals` | `approvals:request` | header `Idempotency-Key`; body `{correlation_id, intent, display{payee_name, masked_account}, ttl_seconds}` → `201 {approval_id, intent_hash, status, expires_at}`. Prompt goes to the token's verified phone. `422 idempotency_key_reused`, `403 subject_mismatch`/`phone_not_verified`, `502 prompt_not_delivered` (retry with same key) |
| `GET /v1/mail/messages?q=&max=` | `mail:read` | up to 20 summaries; `409 mail_not_connected` |
| `GET /v1/mail/messages/{id}` | `mail:read` | text body (plain preferred, HTML stripped), ≤ 64 KiB |
| `POST /v1/connections/google` | `mail:read` | `{authorize_url}` (code + PKCE, single-use state, 10 min) |
| `POST /v1/notifications` | `notify:send` | `{idempotency_key, text, channels[whatsapp,email], email_subject?}`; recipients from token claims only; per-channel `sent/duplicate/unavailable/failed` |
| `POST /v1/system/link-invites` | `channel:system` | `{wa_id, url}`; `url` must be under `LINK_BASE_URL` |
| `GET /.well-known/jwks.json` | none (mTLS) | approval assertion keys |

Public listener (`:8080`): `GET/POST /webhooks/whatsapp`, `GET /oauth/google/callback`, `/healthz`, `/readyz`.

`POST /v1/approvals`, `GET /v1/mail/messages`, `GET /v1/mail/messages/{id}`, `POST /v1/connections/google`
and `POST /v1/notifications` act for a run and also take `Mandate-Delegation` (the run certificate chain;
`contracts/delegation.md`), verified for the route's scope (`approvals:request`, `mail:read`, `notify:send`),
the mTLS peer and the token `sub`. With `DELEGATION_MODE=enforce` a missing, invalid or revoked delegation
is `403 delegation_missing`, `403 delegation_invalid` or `403 delegation_revoked` (detail names the
verifier's reason) before the handler runs; `observe` only logs and counts. `POST /v1/system/link-invites`
(no run yet) takes no delegation.

## Bank agent (`:8443`, callers: orchestrator; operator; MCP server for payment status only)

| Method & path | Scope | Notes |
|---|---|---|
| `POST /v1/payments:evaluate` | `payments:initiate` | header `Mandate-Delegation` (payment certificate chain); `{intent, approval_assertion?}` → `{allow, require_approval, reasons[], intent_hash, payee}`; no side effects |
| `POST /v1/payments` | `payments:initiate` | header `Idempotency-Key`; `{intent, client_reference, approval_assertion?, extraction_claim?}` (the claim is evidence only and is described below) → `202` payment, `200` replay; `403 approval_required` (with `reasons`), `403 policy_denied`, `503 policy_provenance_invalid`, `422 idempotency_key_reused`, `404 mandate_not_found` |
| `GET /v1/payments/{id}` | `payments:initiate` | payment with `receipt` once final or unresolved (an interim receipt, ADR D35) |
| `GET /v1/payments/{id}/evidence?sub=` | operator: mTLS peer in `Bank:EvidenceOperatorIds`, token client in `Bank:EvidenceAgents`, scope `evidence:read` | the evidence bundle (`contracts/evidence.md`) of user `sub`'s final or unresolved payment: version 4 when the external bank signed its final answer (ADR D40), version 3 with the record of what decided it (ADR D36), or version 2 for a payment accepted before that record existed; with the trust authority's audit proof up to acceptance and its inclusion in a signed tree head (ADR D27); not delegation-gated (it must stay readable after the run's certificates expire or are revoked); `403 evidence_operator_only` for anyone else, including the orchestrator; `400 invalid_request` without `sub`; `404 not_found`; `409 evidence_unavailable` before the payment is final or unresolved or when it was made without a delegation, `502 audit_proof_unavailable` |
| `POST /v1/payments/{id}/reconciliation` | operator, as for the evidence export, with scope `payments:reconcile` | header `Idempotency-Key`; `{sub, outcome: settled\|rejected\|not_found, bank_reference}` records the bank's answer about an unresolved payment (ADR D35) and returns it with its final receipt; it never sends a payment; `403 reconciliation_operator_only`, `404 not_found`, `409 payment_not_unresolved`, `409 outcome_not_proven` (not_found inside the bank's 24 h window, or after the bank acknowledged the payment), `422 idempotency_key_reused` |
| `GET /v1/payment-status`, `GET /v1/payment-status/{id}` | status reader: mTLS peer in `Bank:StatusReaderIds`, token client in `Bank:StatusReaderAgents`, scope `payments:read` (ADR D39) | the token user's last 20 payments, newest first, as `{payments: [...]}`, or one payment: `{payment_id, status, amount, currency, payee_name?, created_at, updated_at}`; `403 status_reader_only` for anyone else, and for a status reader on any other route; `404 not_found` |
| `GET /v1/payees` | `payees:read` | active payees: id, display name, masked account, aliases |
| `GET /v1/mandates` | `payees:read` | limits and `period_spent_minor` |
| `GET /.well-known/jwks.json` | none | receipt keys |

`extraction_claim` (ADR D36) is what the orchestrator says about how the bill was read. It never affects
authorization, and it is not proof that a provider ran that model or prompt. Either:

* `{source: "orchestrator_claim", availability: "supplied", configured_model, reported_model, provider_request_id, prompt_hash}`:
  the two provider values may be null and all are at most 200 characters; `provider_request_id` is the
  provider's message id; `prompt_hash` is the base64url SHA-256 of the canonical
  `services/orchestrator-py/src/mandate_orchestrator/prompt_descriptor.json`; or
* `{source: "orchestrator_claim", availability: "unavailable", reason}` with reason `not_supplied`, or
  `legacy_checkpoint` for a run that read the bill before this field existed.

`POST /v1/payments`, `GET /v1/payments/{id}` (scope `payments:initiate`; an expired but otherwise valid delegation
is accepted for this read, as for a replay), `GET /v1/payees` and `GET /v1/mandates` also take `Mandate-Delegation`;
with `DELEGATION_MODE=enforce` a missing, invalid or revoked delegation is `403 policy_denied`
with reasons `delegation_missing`, `delegation_invalid` or `delegation_revoked` before anything is
read from the store; scope, payee, currency and amount are decided by policy
(`scope_exceeds_delegation`, `payee_mismatch_delegation`, `currency_mismatch_delegation`,
`amount_exceeds_delegation`, all hard denies).

Health listener (`:8080`): `/healthz`, `/readyz`.

## Trust authority (`:8443`, callers: orchestrator; bank agent and gateway read-only; operator)

| Method & path | Auth | Notes |
|---|---|---|
| `POST /v1/agents` | `delegations:issue`, orchestrator peer | header `Idempotency-Key`; run or payment certificate; `201`, `200` replay; refusals in contracts/delegation.md section 7 |
| `POST /v1/agents/{serial}:renew` | `delegations:issue`, orchestrator peer | run certificates only; new serial |
| `POST /v1/revocations` | `delegations:revoke` (own workload, by serial or run_id) or `delegations:revoke_any` (operator peer) | header `Idempotency-Key`; optional `block_until` for by sub or workload |
| `GET /v1/revocations` | mTLS allow-list | signed list (`application/jwt`), `ETag` |
| `GET /v1/audit/checkpoint` | mTLS allow-list | signed head of the audit log, also a signed tree head (`tree_size`, `root_hash`) |
| `GET /v1/audit/proof?serial=&serial=[&until=]` | mTLS allow-list | 1 to 3 serials: `{entries, checkpoint}` from the first logged issuance of any of them to the head, the checkpoint signing exactly the last entry (`contracts/evidence.md`); with `until` (unix seconds) the entries stop at the last one at or before `until` and the answer adds `inclusion` (`leaf_index`, `tree_size`, `path`) of that entry in the current signed tree head; `400 invalid_request`, `404 not_found`, `422 proof_too_large` above 10,000 entries |
| `GET /v1/audit/inclusion?seq=&tree_size=` | mTLS allow-list | `{entry, leaf_index, tree_size, path}`: the entry's Merkle audit path (RFC 9162 2.1.3); `400 invalid_request` |
| `GET /v1/audit/consistency?first=&second=` | mTLS allow-list | `{first, second, proof}`: the tree of size `first` is a prefix of the tree of size `second` (RFC 9162 2.1.4); `400 invalid_request` |
| `GET /.well-known/trust-bundle.pem`, `/.well-known/jwks.json` | mTLS allow-list | root and intermediates; list and checkpoint keys |

Health listener (`:8080`): `/healthz`, `/readyz`.

## Orchestrator (`:8080`, public via ingress for `/link/*` only)

`GET /link/start?t=`, `GET /link/callback`, `/healthz`, `/readyz`, `/metrics`.

## MCP server (`:8080`, public via ingress for `/mcp` and its OAuth metadata only)

| Method and path | Auth | Notes |
|---|---|---|
| `POST /mcp` | bearer token with audience `mandate-mcp` from a client in `MANDATE_MCP_ALLOWED_CLIENTS`; `payments:status` for the tools | MCP 2026-07-28, one JSON-RPC message: `server/discover`, `tools/list`, `tools/call` (`payment_status`, `list_recent_payments`); `401` and `403` carry `WWW-Authenticate` with the metadata address and the scope |
| `GET /.well-known/oauth-protected-resource[/mcp]` | none | RFC 9728 metadata: the authorization server and scope |
| `GET /healthz`, `/readyz`, `/metrics` | cluster only | ready once the realm's signing keys were read |
