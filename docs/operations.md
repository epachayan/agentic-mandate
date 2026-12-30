# Operations

## Service levels

| SLO | Target | Signal |
|---|---|---|
| Webhook acknowledged | 99.9 % < 500 ms | gateway `http.server.duration{route=/webhooks/whatsapp}` |
| Message → approval prompt | p95 < 20 s | trace duration `handle io.mandate.channel.message_received.v1` → gateway `POST /v1/approvals` |
| Approval → bank submission | p95 < 5 s | `payments.submit` → first `payments.settle` span |
| No payment stuck non-terminal | 0 older than 6 h | log `needs reconciliation`, `payments` rows `status in (accepted, submitted, unresolved)` |

## Alerts

| Alert | Condition | First action |
|---|---|---|
| Webhook signature failures | `mandate.webhook.rejected_signatures` > 10/min | check Meta app secret rotation; possible probing |
| Foreign approval replies | `mandate.approvals.foreign_reply` > 0 | a prompt was forwarded; contact the user |
| Outbox backlog | `outbox` unpublished rows > 1000 or oldest > 5 min | NATS health, relay logs |
| JetStream consumer lag | `orchestrator-*` num_pending > 500 | KEDA should be scaling; check LLM latency, DB pool |
| Dead letters | messages on `mandate.dlq.orchestrator` | inspect payload; fix producer contract; republish |
| Payment unresolved | `mandate.payments.transitions{to=unresolved}` > 0 | ask the bank by end-to-end id; see reconciliation. The user has been told the outcome is not known and their period limit stays reserved |
| Settlement internal error | a payment becomes unresolved or failed with reason `internal_error` | inspect the exception; reconcile an unresolved one as below. `failed` means it never left |
| Policy unavailable | decision reason `policy_unavailable` | OPA sidecar health; payments fail closed meanwhile |
| Policy provenance invalid | `policy_provenance_invalid` on submit | stop acceptance; compare the pinned `policy/release` inventory, bundle revision and OPA 1.10.1 version; deploy matching artifacts together, never disable the check |
| Delegation rejections | `mandate.delegation.verifications{mode=enforce,reason!=accept}` > 0 for 5 min | read the reason: `revocation_stale` (trust authority or network), `peer_mismatch`/`sub_mismatch` (possible replay), `bad_signature` (bundle drift) |
| Revocation list stale | bank log `revocation list refresh failed` for > 30 s | trust authority health and the bank's mTLS path to it; payments fail closed meanwhile |
| Delegation refusals | trust authority audit `outcome=deny` with `scope_widening` or `ceiling_exceeds_parent` | the orchestrator asked for more than its parent allows: possible compromise; consider revoking the workload |
| Observe mode still on | `mode=observe` series present in production | finish the rollout (below) |
| Replies refused by the gateway | `mandate_orchestrator_replies_refused_total` increases | users are getting no reply (ADR D24): `delegation_missing` usually means the trust authority is down or unreachable from the orchestrator; `delegation_revoked` a revoked run or a kill switch. Restore the trust authority; the affected users can be told through support, since the system cannot message them without a delegation |
| Audit log check failed | `AuditLogCheckFailed`: an `audit-monitor` job failed (`deploy/k8s/alerts/audit-monitor.yaml`) | read the job's log line. `not_checked`: nothing could be verified; fix the cause it names. `tampering_suspected`: treat as trust authority compromise or database tampering: stop issuance (scale the trust authority to zero), preserve the database, investigate (T22) |
| Audit log not checked | `AuditLogNotChecked`: no successful check for an hour; fires after about 70 minutes | the monitor is stopped, not initialised or cannot reach the trust authority; a rewrite would go unnoticed until it runs again |

## Runbooks

### Reconciling a payment with an unknown outcome
1. `SELECT id, subject, end_to_end_id, bank_payment_id, first_sent_at, attempts, reason FROM payments WHERE status='unresolved';`
   A `submitted` payment is still being retried; leave it alone.
2. Ask the bank for the payment by `end_to_end_id` (or by `x-idempotency-key` = payment id). Open
   Banking has no API for this lookup, so it is a support request. Keep the bank's reference. For
   `not_found`, the bank must say that it has no such payment and will not execute it later; an empty
   search result is not enough. If the bank later contradicts a recorded answer, the final state does
   not change: keep the bank's statement and treat it as an incident.
3. Record the answer as the operator (SPIFFE ID `.../sa/trust-operator`, client `mandate-operator`
   with scope `payments:reconcile`), with a new `Idempotency-Key`:
   `POST /v1/payments/{id}/reconciliation {"sub":"<user sub>","outcome":"settled|rejected|not_found","bank_reference":"<reference>"}`.
   The bank agent signs the final receipt and the user is told. `not_found` is refused with
   `outcome_not_proven` until 24 h after `first_sent_at`: until then a delayed request can still land.
4. Never create a new payment for the same intent, and never change `status`, `attempts`,
   `first_sent_at` or `next_attempt_at` by hand: that can send the payment again.

A payment with a `bank_payment_id` is still polled every 5 minutes and may settle by itself.
**Deploying ADR D35** (migration 0004): deploy the orchestrator first. Scale the bank agent to zero and
wait until every old pod is gone (`kubectl wait --for=delete pod -l app.kubernetes.io/name=bank-agent`),
including pods on unreachable nodes. Then migrate, and only then start the new version. A rolling
update is not safe: an old worker sends without recording it, and the database cannot tell. For the
same reason do not roll back to an older version.

**Clocks:** the 23 h limit on resubmission assumes that the bank agent's nodes keep synchronised time
(NTP). Alert on a clock offset above 1 minute.

An uncertain retry uses the creditor and initiation snapshot captured at acceptance. Do not edit
that snapshot during reconciliation. Legacy rows without a snapshot still use the registry; if
their payee is missing, restore the original registry record or reconcile them manually.

### Policy release and migration 0005 (ADR D36)

Deploy the verifier that accepts evidence version 3 first. Pause new payment API traffic and
drain old bank API and settlement writers before applying migration 0005. Existing rows remain
nullable, but the new insert trigger refuses a writer that has no decision record. Deploy the
new bank replicas before resuming new payment acceptance and evidence export; keep traffic
paused until the new replicas and their policy bundle are ready. Payments accepted before the
migration can still settle through the legacy receipt and bundle path: their rows are updated,
not inserted again. Do not restart old bank binaries after migration 0005. If the new rollout
fails, keep writes paused and roll forward with corrected new binaries. Run
`python tools/build_policy_bundle.py --check` on the reviewed release. Archive the `mandate`
archive, `inventory.json`, `bank.env`, the exact Rego/data sources and the orchestrator prompt
descriptor by the policy hash. Deploy one immutable bundle and the matching bank pins together;
do not load loose Rego or data beside it. OPA must report only bundle `mandate`, its expected
revision and tested version 1.10.1 in each decision response. If a mismatch occurs, acceptance
fails closed as `policy_provenance_invalid` and no reservation or bank send occurs. Retain the
archived input and policy artifacts for the payment evidence lifetime.

### Key rotation
* **Approval key (gateway):** add the new key, publish both in JWKS (`keys.JWKS(active, retired...)`),
  switch `APPROVAL_SIGNING_KEY`, keep the old public key for 15 minutes (assertion lifetime).
* **Receipt key (bank-agent):** as above, but keep old public keys published for at least 400 days.
* **Credential KEKs:** add `id:key` to `CREDENTIAL_KEKS` / `MANDATE_VAULT_KEYS`, set the active id,
  deploy, then re-encrypt rows whose `key_id` is the old id; remove the old key afterwards.
* **Agent client key (private_key_jwt):** publish the new key in the agent JWKS Keycloak reads,
  roll the secret, remove the old key after the Keycloak JWKS cache expires.

### Unlinking a user
Delete the row in `identity_links` (orchestrator) and revoke the user's offline session in
Keycloak. Delete `google_credentials` (gateway) and revoke at Google. Payee and mandate rows stay
with the bank sync.

### Agent Trust Layer

Contract: [contracts/delegation.md](../contracts/delegation.md). Rollout per consumer:
`DELEGATION_MODE=observe`, watch `mandate.delegation.verifications` until only `accept` (and
expected reasons) remain, then `enforce` (ADR D22). Production refuses `off`.

**Revoke a run** (a misbehaving conversation): `POST /v1/revocations {"by":"run_id","value":"run_..."}`
with `delegations:revoke` as the orchestrator, or `delegations:revoke_any` from the operator
identity. Its payment certificates are revoked with it. Takes effect at the bank within 30 s
(about 1 s via `trust.revoked.v1`).

**Kill switch for a user or a workload**: as the operator (client `mandate-operator`, SPIFFE ID
`.../sa/trust-operator`), `POST /v1/revocations {"by":"sub","value":"<sub>","reason":"...","block_until":"<RFC 3339, <= 24 h>"}`.
Existing certificates are revoked and new ones refused (`principal_blocked`) until `block_until`.
For a longer stop, also disable the user in Keycloak (no tokens, no calls).

**Stale revocation list**: verifiers fail closed after 30 s without a fresh signed list, so payments
stop. Check the trust authority's `/readyz`, its database and NATS, and the bank's mTLS path to
`:8443`. Do not raise `DELEGATION_MAX_STALENESS_SECONDS` to get payments flowing; it widens the
window in which a revoked delegation still works.

**Rotate the intermediate** (yearly, or at once on suspicion): at the offline root ceremony issue a
new intermediate (CA true, pathLen 0) and add it to the trust bundle next to the old one; roll the
bundle to every verifier; switch the trust authority's `INTERMEDIATE_CERT_FILE`/`_KEY_FILE`; once
the longest certificate lifetime (1 h) has passed, remove the old intermediate from the bundle. On
compromise, revoke the old intermediate's serial as well, so its certificates stop at once.

**Root ceremony notes**: the root key never touches the cluster. Keep it offline (HSM or an
air-gapped machine with split custody), use it only to sign intermediates, record each ceremony
(who, when, serials) and publish the new bundle through the normal release path.

**Rotate the JWS key** (revocation lists, checkpoints): publish the new key in
`/.well-known/jwks.json` next to the old one; verifiers refetch on an unknown `kid`; then sign with
the new key and drop the old one after an hour.

**Audit verification**: fetch `GET /v1/audit/checkpoint`, then verify the hash chain in
`audit_log` up to `count` and compare the head hash; a mismatch means the table was changed.

**Audit monitoring** (ADR D26, D37): every checkpoint is a signed tree head (`tree_size`,
`root_hash`). The `audit-monitor` CronJob checks each new one against the last it stored.

*Set up, once per environment:*
1. Take the trust authority's public signing keys from where they were generated, not from the running
   service, as a JWKS file, and pin them:
   `kubectl -n mandate create configmap audit-monitor-trust-keys --from-file=trust-jwks.json`.
2. Store the first head: `kubectl -n mandate create job --from=cronjob/audit-monitor-init audit-monitor-first`.
   Keep the `tree_size` and `root_hash` it prints somewhere outside the cluster.
   Do not start it while a check is running: they share the state volume. The log must have at least one
   entry: before the first certificate or revocation, `init` says `log_empty`, and checks fail until it has run.
3. Apply the alerts: `kubectl apply -n mandate -f deploy/k8s/alerts/audit-monitor.yaml`. They need the
   Prometheus Operator and kube-state-metrics. Confirm that Prometheus loaded both rules (some
   installations select rules by label) and that a critical alert reaches someone.

*When a check fails:* the heads and the proof are kept in `failures/` on the `audit-monitor-state`
volume; copy them out first. To repeat the check by hand:
`python tools/mandate-verify/mandate_verify.py consistency old.jws new.jws proof.json --trust-jwks trust-jwks.json`.
Never delete the stored head to clear the alert: `state_missing` means that someone already did.
The one exception is a very first `init` that crashed between its two files: `heads.log` exists, `head.jws`
does not, a check says `state_missing` and `init` says `already_initialised`. Confirm that no check has ever
succeeded in this environment, copy `heads.log` out, remove it, and run `init` again.
`state_invalid` means that `head.jws` and `heads.log` disagree or were altered: compare both with the
head you kept outside the cluster. A disk that lost part of a write can also cause it.
`AuditLogCheckFailed` stays on while the failed job exists; delete the job once the cause is resolved.
`checkpoint_stale` can also be a clock that is wrong by more than 5 minutes.

*Rotating the signing key:* add the new public key to the ConfigMap before the trust authority uses it,
and keep the old one until a head signed by the new key has been accepted.

**Export dispute evidence** (ADR D27): as the operator (SPIFFE ID `.../sa/trust-operator`, client
`mandate-operator` with scope `evidence:read`, audience bank-agent),
`GET /v1/payments/{id}/evidence?sub=<user sub>` on the bank agent, then check it offline with
`tools/mandate-verify` (docs/demo.md shows the call). The orchestrator is refused
(`evidence_operator_only`). Each export is logged by the bank with operator, peer and subject.

### Production settings
Start-up refuses insecure settings with an error naming each one (docs/security.md "Production
start-up refusals", ADR D33); a crash-looping pod after a config change usually means one of these:
* Postgres URLs carry `sslmode=verify-full` (Go and Python) or `SSL Mode=VerifyFull` (bank), with
  the database CA available to the pod.
* NATS URLs are `tls://` and each service mounts its own creds file from the `<service>-nats`
  Secret (key `creds`).
* Environment names are exact: `production`, `staging` or `dev` (`TRUST_ENV`, `MANDATE_ENV`) and
  `Production`, `Staging`, `Development` or `Test` (`ASPNETCORE_ENVIRONMENT`).
* The bank's `/v1` API answers only on the internal mTLS port (8443); 8080 serves health only.

### The external bank's response signatures (ADR D40)

Get the bank's response signing keys and issuer from the bank or its directory, not from a response. Mount the JWKS
and set `Bank__VrpResponseJwksFile` and `Bank__VrpResponseIssuer`. If the bank signs every answer, also set
`Bank__VrpRequireSignedResponses=true`; try it in the bank's sandbox first, because an answer without a signature then
leaves a payment open. The same trial shows whether the bank returns the payee account and its scheme exactly as sent, which a
signed answer must. The file is read at start-up: add a new key before the bank starts to use it, and restart. A log
line `bank response signature: ...` with payments that stay open means wrong or outdated keys,
and `signed bank response: ... is not this payment's` means other references or terms than we instructed: ask the bank. A legacy
payment without a saved creditor snapshot cannot match a signed status response to the account originally sent, even if today's
registry has a payee. Reconcile it from the bank's records. Other mismatches are polled again; they are not proof of
failure. Keep old keys for as long as evidence must be checked.

Deploy the verifier that accepts evidence version 4 before the bank agent. Migration 0006 only adds nullable columns.
Migration 0007 (ADR D39) only adds an index; writes to `payments` wait while it is built, so run it at a quiet time on a large table.

### Registering an MCP client (ADR D39)

An MCP client is another agent that may ask about payments. Register only one whose operator you know: it sees the payments of
every user who signs in and consents.

1. Once per environment: put the MCP server's private key in the secret `mcp-server-client-key` (`key.pem`), publish its
   public key as a JWKS, and check that `Bank__StatusReaderIds__0` names the MCP server's SPIFFE ID.
2. Run `deploy/keycloak/configure.py` with `--mcp-jwks-url <JWKS URL>` and `--mcp-client <client id>=<redirect URI>` (repeat for
   each client). The client is public, needs PKCE, and may ask for `payments:status` only.
3. Add the client id to `MANDATE_MCP_ALLOWED_CLIENTS` and roll out. Give the client the address `https://<host>/mcp`.

*To stop a client:* remove it from that list and roll out, and disable it in Keycloak. The delegation kill switch does not
affect reading.

### Database migrations
Each service ships `migrate` as a command and a PreSync Job; migrations run under an advisory
lock, are forward-only, and must be backward compatible with the running version (expand →
deploy → contract). The exceptions are the bank agent's 0004 and 0005, which need the old version stopped first:
see "Deploying ADR D35" and "Policy release and migration 0005" above.

## Capacity notes

* Not yet load-tested; run a load test before setting HPA targets for real traffic.
* Gateway: CPU-bound on webhook HMAC + JSON. WhatsApp throughput is limited by Meta (80 msg/s per number by default; pair limit ~1 per 6 s).
* Orchestrator: dominated by LLM latency (2 calls per bill candidate). Scale by consumer lag; keep
  `MANDATE_MAX_CONCURRENCY` × replicas within the LLM rate limit and the DB pool.
* Bank-agent: one row lock per mandate serialises that user's submissions only.
