# Mandate gateway

Go service that owns the user-facing channels: WhatsApp Business Cloud API webhooks and sending,
the Gmail connection (OAuth code + PKCE, read-only), SMTP receipts, and the **approval lifecycle**.
It is the only holder of the approval signing key: it signs an ES256 approval assertion only after
a reply from the phone number bound to the user's identity-provider record.

It cannot pay and never sees bank credentials.

## Build and test

```sh
go build -o gateway ./cmd/gateway
go vet ./...
go test -race -count=1 ./...
```

Integration tests run when these are set (otherwise they skip):

| Variable | Example |
|---|---|
| `MANDATE_TEST_PG_DSN` | `postgres://postgres@localhost:5432/gateway_test?sslmode=disable` |
| `MANDATE_TEST_NATS_URL` | `nats://localhost:4222` |

The tests also write sample events and JWKS to `contracts/testdata/generated/`, which the bank
agent and contract tests consume, so run this suite first.

Approval display text is signed after sanitising and code-point truncation. The shared vectors
include a supplementary character at the 60-code-point boundary. This binds the prompt data;
it does not guarantee unique payee displays or safe Unicode rendering. See
[`docs/security.md`](../../docs/security.md) and the
[publication report](../../docs/publication-readiness.md).

## Run

```sh
gateway serve      # default: public listener (webhooks, OAuth callback) + internal mTLS listener (/v1)
gateway migrate    # apply database migrations and exit
```

| Listener | Default | Serves |
|---|---|---|
| public | `:8080` | `/webhooks/whatsapp`, `/oauth/google/callback`, `/healthz`, `/readyz` |
| internal | `:8443` (SPIFFE mTLS) | `/v1/approvals`, `/v1/mail/*`, `/v1/connections/google`, `/v1/notifications`, `/v1/system/link-invites`, `/.well-known/jwks.json` |

Configuration is read from the environment; secrets come from files via `*_FILE` variables. See
`internal/config/config.go` for the full list and `tests/e2e/run.sh` for a working local example.

## Layout

| Package | Responsibility |
|---|---|
| `cmd/gateway` | wiring, `serve` / `migrate` |
| `cmd/gateway` | `serve` (named start-up steps in `serve.go`, the delegation gate in `delegation_gate.go`) and `migrate` |
| `internal/httpapi` | `Server`: thin handlers by resource (webhook, approvals, mail, notifications), the delegation gate, RFC 9457 problem details |
| `internal/model` | persistent types; `Store` composed of role interfaces (inbound, approvals, credentials, notifications, outbox) |
| `internal/approval` | approval lifecycle and assertion signing |
| `internal/whatsapp` | webhook verification and parsing, rate-limited client, 24 h window |
| `internal/mail` | Gmail connector, SMTP |
| `internal/events` | CloudEvents, transactional outbox relay, JetStream |
| `internal/store` | Postgres and in-memory stores, held to one contract suite |
| `internal/keys` | ES256 keys, JWKS, AES-GCM keyring |
| `internal/canon` | canonical intent and hash (RFC 8785 subset) |
| `internal/revocation` | the trust authority's signed revocation list, cached and refreshed (`Accept` = verify the JWS, parse the list, install it) |
| `../../libs/go` | shared with the trust authority: `delegation` (verifier), `auth`, `spiffetls`, `telemetry`, `problem`, `revocationlist` (ADR D28) |

Design details: `docs/design.md` §5.
