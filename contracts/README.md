# Contracts

Everything two services must agree on lives here. Each service's test suite checks itself against
these files, so a change here breaks the build of every service that hasn't followed it.

| File | What it pins down | Checked by |
|---|---|---|
| `canonical-intent.md` | The payment intent object and how `intent_hash` is computed | Go, Python and C# tests against `testdata/intent-vectors.json` |
| `tokens.md` | Access-token claims, approval assertions, payment receipts | JWS interop tests in the gateway, orchestrator and bank agent; gateway and bank against `testdata/approval-display-vectors.json` |
| `delegation.md` | Agent certificates, `Mandate-Delegation` header, verification rules R1 to R11, trust authority API, revocation list, audit log and Merkle tree | every verifier against `testdata/delegation-vectors.json`; the trust authority and `tools/mandate-verify` against `testdata/merkle-vectors.json` |
| `evidence.md` | The dispute evidence bundle (versions 1 to 4), its named failure types and the answers per dispute question | `tools/mandate-verify` tests, the e2e journey |
| `events/*.schema.json` | CloudEvents envelope + every event payload | Python contract test validates samples emitted by Go and C# tests |
| `testdata/` | Golden vectors and generated samples | |

The HTTP APIs are listed in `docs/api.md`.

## Event catalogue

All events are CloudEvents 1.0 in structured JSON mode, published to the NATS JetStream stream
`MANDATE` (subjects `mandate.>`). Every event carries the `traceparent` extension (W3C Trace
Context) and `correlationid` (the orchestrator run id when there is one). The JetStream message id
header (`Nats-Msg-Id`) is always the CloudEvent `id`, so a republish after a crash is dropped by
the stream's duplicate window.

| Subject | `type` | Producer | Consumer |
|---|---|---|---|
| `mandate.channel.inbound` | `io.mandate.channel.message_received.v1` | gateway | orchestrator |
| `mandate.approval.decided` | `io.mandate.approval.decided.v1` | gateway | orchestrator |
| `mandate.payment.status` | `io.mandate.payment.status_changed.v1` | bank-agent | orchestrator |
| `mandate.trust.revoked` | `io.mandate.trust.revoked.v1` | trust-authority | bank-agent, gateway |

Versioning rule: additive fields are allowed within a `.vN` type; removing or retyping a field means
a new type `.vN+1`, published alongside the old one until all consumers move.
