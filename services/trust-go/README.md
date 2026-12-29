# trust-go: the trust authority

Issues, renews and revokes agent certificates for the Agent Trust Layer, and keeps a hash-chained
audit log with an RFC 6962 Merkle tree beside it (signed tree heads, inclusion and consistency
proofs). Contract: [contracts/delegation.md](../../contracts/delegation.md). Design:
[docs/trust-layer/REPORT.md](../../docs/trust-layer/REPORT.md), ADRs D13 to D27.

It holds the online intermediate CA key and a JWS key for revocation lists and checkpoints. It holds
no approval, receipt or bank key and has no network path to the bank (each service holds only its own secrets, docs/security.md).

| Path | What |
|---|---|
| `cmd/trust` | `serve` (in named steps in `serve.go`) and `migrate` |
| `internal/httpapi` | `Server`: thin handlers grouped by resource (issuance, revocation, audit, well-known); `mutation.go` is the shared peer, principal and idempotency front half |
| `internal/issuance` | issuance use cases: admit (kill switch, rate limits), plan a run or payment certificate or a renewal, issue (sign and store atomically) |
| `internal/ratelimit` | per-key token buckets with idle eviction |
| `internal/ca` | `Signer` interface, file signer, certificate issuance |
| `internal/policy` | allow-lists, caps, narrowing; the refusal names and `Refuse*` constructors |
| `internal/store` | memory and Postgres, one contract suite, role interfaces (`CertificateStore`, `IdempotencyStore`, `RevocationStore`, `AuditLog`, `OutboxQueue`); migrations (0003 adds the Merkle nodes; `trust migrate` backfills older rows) |
| `internal/revoke` | revocation authority, subtree resolution, signed numbered list |
| `internal/audit` | hash chain, Merkle tree and proofs, signed tree heads (ADR D26) |
| `internal/events` | transactional outbox relay to JetStream |
| `../../libs/go` | shared with the gateway: `delegation` (verifier R1 to R11, held to the golden vectors), `auth`, `spiffetls`, `telemetry`, `problem`, `revocationlist` (ADR D28) |

## Run and test

```sh
make trust                                   # go vet + race tests
MANDATE_TEST_PG_DSN=postgres://postgres@127.0.0.1:55432/trust_test?sslmode=disable make trust
trust migrate                                # apply migrations (Kubernetes pre-install Job)
trust serve
```

## Configuration

| Variable | Meaning |
|---|---|
| `TRUST_ENV` | `production` (default), `staging`, `dev`; any other value is refused, and staging gets the production checks (ADR D33) |
| `HEALTH_ADDR`, `INTERNAL_ADDR` | default `:8080`, `:8443` (e2e: 28301, 28302) |
| `DATABASE_URL` / `_FILE` | Postgres; production and staging require `sslmode=verify-full` or `verify-ca` (ADR D33) |
| `NATS_URL`, `NATS_CREDS_FILE`, `NATS_REPLICAS` | JetStream for `trust.revoked.v1`; production and staging require `tls://` and a creds file |
| `OIDC_ISSUER`, `OIDC_JWKS_URL`, `OIDC_AUDIENCE` | token validation (audience `trust-authority`) |
| `ALLOWED_AGENTS` | `azp` allow-list, default `mandate-agent,mandate-operator` |
| `SVID_MODE` and `SVID_*_FILE`, `TRUST_DOMAIN` | as in the gateway; production refuses `insecure-dev` |
| `ALLOWED_CALLERS` | SPIFFE IDs accepted at the TLS handshake |
| `ISSUER_IDS` | SPIFFE IDs that may issue and renew (the orchestrator) |
| `OPERATOR_IDS` | SPIFFE IDs that may use `delegations:revoke_any` |
| `MONITOR_IDS` | SPIFFE IDs that may read signed tree heads and consistency proofs, and nothing else (ADR D37); they must also be in `ALLOWED_CALLERS` |
| `WORKLOAD_SCOPES` | `spiffe://a=scope scope;spiffe://b=scope` |
| `INTERMEDIATE_CERT_FILE`, `INTERMEDIATE_KEY_FILE` | the online CA; the root key is never read |
| `TRUST_BUNDLE_FILE` | root + intermediates, published at `/.well-known/trust-bundle.pem` |
| `SIGNING_KEY_FILE` | EC P-256 JWS key (revocation lists, checkpoints) |
| `RUN_TTL`, `RUN_TTL_MAX`, `PAYMENT_TTL`, `PAYMENT_TTL_MAX` | 30m, 1h, 10m, 15m |
| `CURRENCIES`, `AMOUNT_CAPS` | `INR`, `INR=50000000` |
| `RATE_PER_MINUTE` | per workload and per sub, default 120 |
