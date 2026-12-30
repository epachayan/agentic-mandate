# Architecture

A one-page summary. The full high-level and low-level design is in [design.md](design.md).

## What it does

A user writes on WhatsApp: *"pay my BESCOM bill"*. The agent finds the bill in the user's Gmail,
matches the biller to a payee the user registered with their bank, asks for approval on WhatsApp
when policy requires it, pays through the bank's Open Banking VRP API, and confirms by WhatsApp
and email with a signed receipt.

## Services

| Service | Language | Owns | Never has |
|---|---|---|---|
| **gateway** | Go | WhatsApp webhooks and sending, Gmail connection (Google refresh tokens), SMTP, approval lifecycle and the approval signing key | bank credentials, the ability to pay |
| **orchestrator** | Python, LangGraph | the conversation and workflow state, account links (realm refresh tokens), the LLM | Google tokens, bank credentials, signing keys |
| **trust-authority** | Go | agent certificates (online intermediate CA key), revocation list, hash-chained audit log with a Merkle tree | approval, receipt or bank keys, any path to the bank, the ability to pay |
| **bank-agent** | C#, ASP.NET Core | payee and mandate registry, payment execution, spend limits, receipts and the bank's Open Banking credentials | Google tokens, WhatsApp credentials, the approval key |
| **mcp-server** | Python | the MCP endpoint through which other agents read payment status (ADR D39) | any scope that can pay, a path to the gateway or the trust authority, account numbers |

Each service holds the secrets for the systems it talks to. These boundaries constrain a
compromised orchestrator while the gateway, bank agent, registry and policy remain trusted.
The bank agent holds payment credentials and is part of the trusted computing base:

* the orchestrator can ask for a payment, but the bank agent only pays **registered payees**,
  within the **mandate's limits**, and needs a **gateway-signed approval** above the auto-approve
  threshold;
* the gateway can sign approvals, but cannot pay, and only signs after a reply from the phone
  number in the user's identity-provider record;
* the bank agent has no path to the user except through events;
* the trust authority can mint agent certificates within its configured caps, but cannot pay,
  approve, or reach the bank.

**Agent Trust Layer.** On top of these controls (it replaces none of them), every orchestrator run
gets its own X.509 agent certificate from the trust authority, and each payment a sub-agent
certificate bound to one payee, one currency and one ceiling. Every call carries the chain in
`Mandate-Delegation`; the bank agent verifies it against the mTLS peer, the token subject and the
signed revocation list before it touches anything, and policy hard-denies any mismatch. A run, a
user or a workload can be revoked (up to the 30 s list-staleness bound, about 1 s on the event
path), and every issue and refusal is in a hash-chained
audit log whose signed tree heads (ADR D26) let a monitor prove it was never rewritten. Contract:
[contracts/delegation.md](../contracts/delegation.md); design:
[trust-layer/REPORT.md](trust-layer/REPORT.md); ADRs D13 to D27.

## Request flow

```mermaid
sequenceDiagram
  autonumber
  actor U as User (WhatsApp)
  participant G as gateway (Go)
  participant N as NATS JetStream
  participant O as orchestrator (LangGraph)
  participant K as Keycloak
  participant B as bank-agent (C#)
  participant P as OPA (sidecar)
  participant X as Bank (Open Banking VRP)

  U->>G: "pay my BESCOM bill" (signed webhook)
  G->>N: message_received (outbox, Nats-Msg-Id)
  N->>O: deliver
  O->>K: refresh + RFC 8693 exchange (aud=gateway, scope=mail:read)
  O->>G: search & read mail (mTLS + token)
  O->>O: LLM extracts fields, code checks amount is printed, payee is registered
  O->>B: evaluate intent (aud=bank-agent, scope=payments:initiate)
  B->>P: policy decision
  B-->>O: require_approval
  O->>G: create approval (intent + display)
  G->>U: "Approve ₹2,450.00 to BESCOM (XXXX1234)?" [Approve][Reject]
  U->>G: Approve (signed webhook, same wa_id)
  G->>N: approval.decided + ES256 approval assertion
  N->>O: resume run
  O->>B: submit payment + assertion (Idempotency-Key)
  B->>B: verify assertion (gateway JWKS), consume jti, lock mandate, re-check limit
  B->>P: policy decision (approval valid)
  B-->>O: 202 accepted
  B->>X: VRP payment (mTLS, private_key_jwt, detached JWS, x-idempotency-key)
  X-->>B: Pending → AcceptedSettlementCompleted
  B->>N: payment.status_changed + ES256 receipt
  N->>O: resume run
  O->>G: notify (WhatsApp + email)
  G->>U: "Paid ₹2,450.00 to BESCOM"
```

## Standards and libraries

| Concern | Standard | Implementation |
|---|---|---|
| User delegation | OAuth 2.1 code + PKCE (S256), refresh rotation | Keycloak 26; `deploy/keycloak/configure.py` |
| Least privilege per call | RFC 8693 token exchange, one audience + one scope | Keycloak standard token exchange; `security/tokens.py` |
| Access tokens | RFC 9068 JWT profile, RFC 8725 BCP | go-jose v4; Microsoft.IdentityModel + JwtBearer; PyJWT |
| Client authentication | RFC 7523 `private_key_jwt` | orchestrator → Keycloak; bank-agent → bank |
| Workload identity | SPIFFE X.509-SVID, mTLS TLS 1.3 | SPIRE; go-spiffe (Go), spiffe-helper files (C#, Python) |
| Authorisation policy | Rego | OPA sidecar, fail closed |
| Signed artefacts | RFC 7515 JWS, ES256, explicit `typ` | approval assertion, payment receipt |
| Canonical hashing | RFC 8785 JCS (flat-string subset) | three implementations, one set of golden vectors |
| Bank payments | UK Open Banking VRP 3.1, FAPI-style mTLS + detached JWS | `OpenBankingVrpAdapter` |
| Messaging | WhatsApp Business Cloud API | HMAC-SHA256 webhooks, 24 h window, templates |
| Events | CloudEvents 1.0 structured mode, W3C Trace Context | NATS JetStream, transactional outbox, dedupe |
| Errors | RFC 9457 problem details | all HTTP APIs |
| Idempotency | `Idempotency-Key` (IETF httpapi draft semantics) | approvals, payments, notifications |
| Workflow durability | checkpoint per step, interrupts for humans/events | LangGraph + PostgresSaver |
| Observability | OpenTelemetry traces + metrics (OTLP) | gateway, orchestrator, bank agent and trust authority; the MCP server has Prometheus metrics only; the collector redacts PII |
| Supply chain | SLSA provenance, SBOM, keyless signing | buildx + cosign in CI |

## Reliability properties

* **Exactly-once effect over at-least-once delivery.** Every event is published from a
  transactional outbox (state change and event commit together) with `Nats-Msg-Id` set to the
  CloudEvent id, so the stream drops republished duplicates; every consumer also records event ids
  in an inbox.
* **No double payment.** The orchestrator's run id is derived from the triggering message, its
  payment idempotency key from the run id; the bank agent stores the key with a request
  fingerprint (replay → same payment, different body → 422); the bank receives the payment id as
  `x-idempotency-key`; an approval's `jti` is a unique column, so one approval authorises one
  payment.
* **Mandate rules hold under concurrency.** Status, validity, currency, individual ceiling and
  period limit are re-checked inside the insert transaction under a row lock on the mandate. The
  locked period limit is the value used for the aggregate check. Tested with concurrent
  submissions and with mandate changes between policy evaluation and commit.
* **Unknown outcomes are not failures.** A timeout or 5xx after the request reached the bank
  marks the payment `submitted` with `outcome_unknown` and resubmits with the same idempotency
  key, for at most 23 hours after the first send. Each send is recorded before it happens. Without
  an answer the payment becomes `unresolved`, never `failed`: the user is told the outcome is not
  known, the spend stays reserved, and only the bank's answer, polled or recorded by an operator,
  closes it (ADR D35). The creditor and initiation are captured when the payment is accepted, so these retries do
  not depend on mutable registry state. Settlement tests cover retries and ownership of the
  accepted instruction; current execution evidence is in [publication-readiness.md](publication-readiness.md).
* **Crash-safe workflows.** LangGraph checkpoints each step to Postgres (`durability="sync"`); a
  run waiting for a human or a bank survives restarts (tested by tearing down and rebuilding the
  process); per-run advisory locks serialise events for one run across replicas.
* **Horizontal scale.** All five services keep their state outside the process; work is leased with
  `FOR UPDATE SKIP LOCKED` (outbox relays, settlement workers) or JetStream durable consumers
  (orchestrator, scaled by KEDA on consumer lag).
