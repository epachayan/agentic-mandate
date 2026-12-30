# Mandate: High-Level and Low-Level Design

This is the single design reference. It is written from the code in this repository: every number
(timeouts, limits, retry counts) is the value the code actually uses, and file paths point to where
each piece lives. Shorter companion documents go deeper on one aspect each:
[architecture.md](architecture.md) (summary and standards), [security.md](security.md) (threat model),
[decisions.md](decisions.md) (trade-offs), [api.md](api.md) (endpoints), [operations.md](operations.md)
(runbooks), [../contracts/](../contracts/) (wire formats).

**Contents**

1. [Context and goals](#1-context-and-goals)
2. [High-level design](#2-high-level-design)
3. [Trust boundaries and identity](#3-trust-boundaries-and-identity)
4. [Key flows](#4-key-flows)
5. [LLD: gateway (Go)](#5-lld-gateway-go)
6. [LLD: orchestrator (Python, LangGraph)](#6-lld-orchestrator-python-langgraph)
7. [LLD: bank agent (C#)](#7-lld-bank-agent-c)
8. [Shared contracts](#8-shared-contracts)
9. [Data models](#9-data-models)
10. [Failure handling](#10-failure-handling)
11. [Deployment design](#11-deployment-design)
12. [Observability](#12-observability)
13. [Configuration reference](#13-configuration-reference)
14. [Extension points](#14-extension-points)

---

## 1. Context and goals

**Problem.** Let a user delegate a real-money task to an AI agent across three channels
(WhatsApp for conversation and approval, Gmail for the bill, a bank for payment) without the agent,
its model, or any single compromised service being able to move money to the wrong place.

**Functional scope**

| # | Capability |
|---|---|
| F1 | Receive WhatsApp messages; reply within and outside the 24 h service window |
| F2 | Link a WhatsApp number to an identity-provider account (OAuth 2.1 + PKCE, verified phone) |
| F3 | Connect Gmail read-only; find and read bill emails |
| F4 | Extract bill fields with an LLM; validate them deterministically |
| F5 | Match the biller to a payee the user registered with their bank |
| F6 | Decide by policy whether to pay, refuse, or ask for approval |
| F7 | Ask for approval on WhatsApp; turn the reply into a verifiable signed assertion |
| F8 | Pay through the bank's Open Banking VRP API; track to settlement |
| F9 | Confirm by WhatsApp and email with a signed receipt |

**Quality goals (in priority order)**

1. **Safety of funds**: no payment without policy, no payment to an unregistered payee, no
   above-threshold payment without a human approval bound to that exact payment, never twice.
2. **Correctness under failure**: at-least-once delivery everywhere, exactly-once effect.
3. **Least privilege**: each service holds only its own secrets; each call carries a token for
   one audience and one scope.
4. **Horizontal scalability**: stateless services, leased work, broker-driven autoscaling.
5. **Operability**: tracing across all hops, metrics, runbooks, forward-only migrations.

**Non-goals**: registering payees (done at the bank), general chat, multi-currency FX, card
payments.

---

## 2. High-level design

### 2.1 System context

```mermaid
flowchart LR
  user([User on WhatsApp])
  subgraph mandate [Mandate platform]
    gw[gateway]
    orch[orchestrator]
    bank[bank-agent]
    trust[trust-authority]
    mcp[mcp-server]
  end
  other([Another agent, MCP client])
  meta[[WhatsApp Business Cloud API]]
  google[[Google OAuth + Gmail API]]
  llm[[LLM API]]
  idp[[Keycloak realm]]
  aspsp[[Bank: Open Banking VRP]]
  smtp[[SMTP relay]]

  user <-->|messages, approvals| meta
  meta <-->|webhooks / send| gw
  gw <-->|OAuth, mail read| google
  gw -->|receipts by email| smtp
  orch -->|extraction only| llm
  orch <-->|code+PKCE, refresh, token exchange| idp
  gw -.->|JWKS| idp
  bank -.->|JWKS| idp
  bank <-->|mTLS, private_key_jwt, signed requests| aspsp
  orch -->|agent certificates| trust
  gw & bank -.->|revocation list| trust
  other -->|payment status only| mcp
  mcp -.->|JWKS, token exchange| idp
  mcp -->|read status| bank
```

### 2.2 Containers

```mermaid
flowchart TB
  subgraph gwbox [gateway - Go]
    gwpub[public listener :8080<br/>webhooks, OAuth callback]
    gwint[internal listener :8443<br/>SPIFFE mTLS, /v1 API, JWKS]
    gwbg[background: outbox relay,<br/>approval expiry, purge]
    gwdb[(Postgres: gateway)]
  end
  subgraph orbox [orchestrator - Python]
    orapi[HTTP :8080<br/>/link, health, metrics]
    orcons[JetStream consumers x3]
    orgraph[LangGraph workflow]
    ordb[(Postgres: orchestrator<br/>links, inbox, checkpoints)]
  end
  subgraph bkbox [bank-agent - C#]
    bkint[internal listener :8443<br/>SPIFFE mTLS, /v1 API]
    bkopa[OPA sidecar :8181]
    bkbg[background: settlement worker,<br/>outbox relay]
    bkdb[(Postgres: bank)]
  end
  subgraph trbox [trust-authority - Go]
    trint[internal listener :8443<br/>SPIFFE mTLS, /v1 API]
    trbg[background: outbox relay]
    trdb[(Postgres: trust)]
  end
  subgraph mcbox [mcp-server - Python]
    mcapi[public HTTP: /mcp and<br/>OAuth metadata, no database]
  end
  nats{{NATS JetStream<br/>stream MANDATE}}

  gwbg -->|channel.inbound, approval.decided| nats
  bkbg -->|payment.status| nats
  nats --> orcons --> orgraph
  orgraph -->|mTLS + token| gwint
  orgraph -->|mTLS + token| bkint
  bkint --> bkopa
  bkint -.->|mTLS: approval JWKS| gwint
  orgraph -->|mTLS + token| trint
  gwint & bkint -.->|mTLS: revocation list| trint
  mcapi -->|mTLS + exchanged token| bkint
  trbg -->|trust.revoked| nats
  gwpub & gwint & gwbg --- gwdb
  orapi & orcons & orgraph --- ordb
  bkint & bkbg --- bkdb
  trint & trbg --- trdb
```

### 2.3 Responsibilities and secrets

| Service | Owns | Secrets it holds | Cannot |
|---|---|---|---|
| gateway | channels, Gmail connection, approval lifecycle | WhatsApp app secret + system token, Google client secret + users' Google refresh tokens (sealed), SMTP password, **approval signing key** | pay; read realm refresh tokens |
| orchestrator | conversation, workflow state, account links, LLM calls | realm client key (`private_key_jwt`), users' realm refresh tokens (sealed), link-ticket HMAC key, LLM API key | sign approvals; touch Google or bank credentials |
| bank-agent | payee/mandate registry, policy enforcement, execution, receipts | **receipt signing key**, Open Banking seal (signing) and transport certificates | prompt the user; sign approvals |
| trust-authority | agent certificates, revocation, audit log (section 15) | **intermediate CA key**, checkpoint and revocation-list signing key | pay; sign approvals or receipts |
| mcp-server | payment status for other agents (ADR D39) | its realm client key (`private_key_jwt`) | pay; reach the gateway or the trust authority; show account numbers |

### 2.4 Communication styles

| From → To | Style | Why |
|---|---|---|
| WhatsApp → gateway | HTTPS webhook, HMAC-signed | Meta's model; acknowledged fast, processed via outbox |
| gateway → orchestrator | event (NATS) | decouples user traffic from LLM latency; durable, replayable |
| orchestrator → gateway / bank-agent | synchronous HTTPS, mTLS + bearer, idempotent | needs an answer to continue the workflow |
| bank-agent → orchestrator | event (NATS) | settlement is asynchronous (seconds to hours) |
| bank-agent → bank | HTTPS, FAPI-style | Open Banking standard |
| orchestrator → trust-authority | synchronous HTTPS, mTLS + bearer, idempotent | a certificate is needed before the call it authorises |
| trust-authority → bank-agent / gateway | event (NATS), and a signed list they fetch every 10 s | the event is fast; the list still works when events are lost |
| another agent → mcp-server | MCP over HTTPS, OAuth bearer token for this server only | open standard; the token is exchanged, never passed on (ADR D39) |
| mcp-server → bank-agent | synchronous HTTPS, mTLS + exchanged token, read only | the bank decides what this identity may read |

---

## 3. Trust boundaries and identity

### 3.1 Boundaries

```mermaid
flowchart LR
  subgraph internet [Internet - untrusted]
    meta[Meta webhooks]
    browser[User browser]
    email[Email content]
  end
  subgraph edge [Ingress - TLS termination, rate limits]
    ing1[hooks.mandate.example<br/>2 exact paths]
    ing2[agent.mandate.example<br/>/link/ only]
  end
  subgraph cluster [Cluster - namespace mandate, default-deny]
    gw[gateway]
    orch[orchestrator]
    bank[bank-agent + OPA]
  end
  meta --> ing1 --> gw
  browser --> ing2 --> orch
  email -. data only, never instructions .-> orch
  orch == mTLS: orchestrator SVID ==> gw
  orch == mTLS: orchestrator SVID ==> bank
  bank == mTLS: bank-agent SVID, JWKS only ==> gw
```

### 3.2 Two kinds of identity on every internal call

| Layer | Answers | Mechanism | Checked by |
|---|---|---|---|
| Workload | *which service is calling?* | SPIFFE X.509-SVID, TLS 1.3 mutual auth, allow-list of SPIFFE IDs per listener | gateway: go-spiffe `AuthorizeOneOf`; bank-agent: Kestrel client-cert callback (`SvidFiles.ValidatePeer`); orchestrator: peer URI SAN on every response |
| User delegation | *on whose behalf, for what?* | JWT access token: `iss`, `aud` = this service, `scope` = this operation, `azp` = `mandate-agent`, `sub` = user | gateway: `auth.Validator`; bank-agent: ASP.NET JwtBearer + scope policies + `CallerFactory` |

SPIFFE IDs follow `spiffe://mandate.internal/ns/<namespace>/sa/<service-account>`.

### 3.3 Token lifecycle (orchestrator → Keycloak)

```mermaid
sequenceDiagram
  participant O as orchestrator TokenService
  participant DB as orchestrator DB
  participant K as Keycloak
  Note over O: user_token(sub, audience, scope)
  O->>O: cache hit for (sub, aud, scope)? return
  O->>DB: BEGIN, pg_advisory_xact_lock("rt:"+sub)
  DB-->>O: sealed refresh token
  O->>O: AES-256-GCM open (AAD = sub)
  O->>K: grant_type=refresh_token + client_assertion (private_key_jwt)
  K-->>O: base access token + rotated refresh token
  O->>DB: store new sealed refresh token, COMMIT
  O->>K: RFC 8693 token-exchange(subject_token=base, audience, scope)
  K-->>O: token with aud=[audience], scope=scope, phone/email claims
  O->>O: cache until expiry - 30 s
```

The advisory lock matters because Keycloak rotates refresh tokens and rejects reuse
(`revokeRefreshToken`, `refreshTokenMaxReuse=0`). Without it, two replicas refreshing at the
same moment would revoke the user's session.

Scope → audience mapping (enforced by Keycloak client scopes, `deploy/keycloak/configure.py`):

| Scope | Audience | Used for |
|---|---|---|
| `mail:read` | gateway | search/read Gmail, start Google connect |
| `approvals:request` | gateway | create approval |
| `notify:send` | gateway | WhatsApp/email notifications |
| `channel:system` | gateway | link invites (client credentials, no user) |
| `payees:read` | bank-agent | list payees and mandates |
| `payments:initiate` | bank-agent | evaluate, submit, read payments |
| `payments:status` | mandate-mcp | another agent asks the MCP server about payments (ADR D39) |
| `payments:read` | bank-agent | the MCP server reads payment status; it cannot pay |

---

## 4. Key flows

### 4.1 Account linking (first contact)

```mermaid
sequenceDiagram
  autonumber
  actor U as User
  participant G as gateway
  participant O as orchestrator
  participant K as Keycloak
  U->>G: first message (signed webhook)
  G->>O: message_received (via NATS)
  O->>O: no identity_links row for wa_id
  O->>O: ticket = HMAC(wa_id, exp=+10 min, nonce)
  O->>G: POST /v1/system/link-invites (client-credentials token)
  G->>G: URL must start with LINK_BASE_URL
  G->>U: "link your account: https://agent/link/start?t=..."
  U->>O: GET /link/start?t=ticket
  O->>O: verify ticket, create state, nonce, PKCE verifier (link_sessions, 10 min)
  O-->>U: 302 to Keycloak authorize (S256 challenge)
  U->>K: sign in
  K-->>U: 302 /link/callback?code&state
  U->>O: GET /link/callback
  O->>O: take session (DELETE ... RETURNING, single use)
  O->>K: code + code_verifier
  K-->>O: id_token, access token, refresh token
  O->>O: verify id_token (JWKS, iss, aud, nonce), require phone_number_verified and phone == ticket wa_id
  O->>O: seal refresh token, upsert identity_links (1:1 number to account)
  O-->>U: "Linked"
```

### 4.2 Gmail connection

```mermaid
sequenceDiagram
  autonumber
  actor U as User
  participant O as orchestrator
  participant G as gateway
  participant GG as Google
  O->>G: GET /v1/mail/messages (mail:read)
  G-->>O: 409 mail_not_connected
  O->>G: POST /v1/connections/google
  G->>G: state (32 bytes) + PKCE verifier into oauth_states (10 min)
  G-->>O: authorize_url (offline, prompt=consent, S256)
  O->>G: notify user with the URL
  G->>U: WhatsApp message with link
  U->>GG: consent to gmail.readonly
  GG-->>U: 302 gateway /oauth/google/callback?code&state
  U->>G: callback
  G->>G: take state (single use), exchange code + verifier
  G->>G: refresh token sealed with AAD = sub, store google_credentials
  G-->>U: "Gmail connected"
```

### 4.3 Pay a bill (main path)

The diagram in [architecture.md](architecture.md#request-flow) shows the whole path across
services. Section 6.3 shows the same path as workflow states.

### 4.4 Approval decision

```mermaid
sequenceDiagram
  autonumber
  actor U as User
  participant G as gateway
  participant N as NATS
  participant O as orchestrator
  O->>G: POST /v1/approvals (Idempotency-Key = run_id:approval)
  G->>G: validate intent, intent.subject == token sub, phone verified
  G->>G: INSERT approvals ON CONFLICT (subject, key) DO NOTHING
  G->>U: buttons apv:<id>:approve / apv:<id>:reject (or template if window closed)
  U->>G: button reply (signed webhook)
  G->>G: from == approvals.wa_id? not expired? still pending?
  G->>G: sign ES256 assertion (typ mandate-approval+jwt, jti=approval id, intent_hash)
  G->>G: one TX: UPDATE status WHERE status='pending', insert inbound dedupe row, insert outbox event
  G->>N: approval.decided (relay, Nats-Msg-Id)
  N->>O: resume run at await_approval
```

### 4.5 Settlement

Acceptance stores the creditor account and VRP initiation as a payment-owned snapshot. The first
bank send still requires the registered payee to be active and the mandate to be authorised and
unexpired. Once a request may have reached the bank, retries use only that immutable snapshot and
the original idempotency key, so later registry edits or removals cannot redirect or strand it.
Rows accepted before the snapshot migration keep the legacy registry lookup path and are sent to
reconciliation if that registry entry is no longer available.

```mermaid
sequenceDiagram
  autonumber
  participant W as settlement worker
  participant DB as bank DB
  participant X as Bank VRP API
  participant N as NATS
  W->>DB: claim due payments (FOR UPDATE SKIP LOCKED, lease 2 min)
  W->>DB: record the send (first_sent_at, version check), stop if the lease was lost
  W->>X: POST /domestic-vrps (x-idempotency-key = payment id, x-jws-signature)
  alt Settled
    X-->>W: AcceptedSettlementCompleted
    W->>DB: status settled + receipt + outbox event (one TX, version check)
  else Pending
    X-->>W: Pending
    W->>DB: status submitted, poll again in 10 s
    W->>X: GET /domestic-vrps/{id}
  else Rejected
    X-->>W: Rejected, or 4xx to the first send
    W->>DB: status rejected + receipt
  else timeout, 408 or 5xx after send
    W->>DB: status submitted, reason outcome_unknown, backoff
    W->>X: resubmit later with the SAME idempotency key, at most 23 h after the first send
    W->>DB: still no answer: status unresolved + interim receipt (ADR D35)
  end
  W->>N: payment.status_changed (relay)
```

---

## 5. LLD: gateway (Go)

### 5.1 Packages

```mermaid
flowchart TB
  main[cmd/gateway<br/>serve in named steps, migrate] --> httpapi & approval & mail & events & store & spiffetls & telemetry & config
  httpapi[internal/httpapi<br/>Server, handlers by resource] --> approval & mail & whatsapp & auth & model
  approval[internal/approval<br/>lifecycle, assertion signing] --> whatsapp & store & events & keys & canon & auth
  mail[internal/mail<br/>Gmail connector, SMTP] --> keys & store
  whatsapp[internal/whatsapp<br/>webhook verify/parse, client, window] --> model
  events[internal/events<br/>CloudEvents, outbox relay, JetStream] --> model
  store[internal/store<br/>Postgres, Memory] --> model
  auth[libs/go/auth<br/>JWT validation, JWKS cache, scopes]
  keys[internal/keys<br/>ES256 key, JWKS, AES-GCM keyring]
  canon[internal/canon<br/>canonical intent, hash]
  model[internal/model<br/>types, Store and role interfaces]
  spiffetls[libs/go/spiffetls<br/>SPIFFE source: workload API or files]
```

`model.Store` is the only persistence contract, composed of role interfaces: `InboundStore`,
`ApprovalStore`, `CredentialStore`, `NotificationStore` and `OutboxQueue`. Each consumer depends on
the smallest one (`approval.Service` on `ApprovalStore`, `mail.Gmail` on `CredentialStore`, the
relay on `OutboxQueue`, the handlers on inbound and notification). `store.Postgres` (pgx) and
`store.Memory` are both held to the same contract suite (`store_contract_test.go`).

`internal/httpapi` is the `Server` type with thin handlers grouped by resource:
`webhook_handlers.go`, `approval_handlers.go`, `mail_handlers.go`, `notification_handlers.go`
(notifications and link invites share `deliverOnce`), `delegation.go` (the Mandate-Delegation
gate) and `json.go`. `cmd/gateway` starts in named steps (`connectNATS`, `buildServices`,
`buildServer`, `delegationGate`, `internalListener`, `startBackground`, `runUntilDone`).

### 5.2 Webhook processing

```mermaid
flowchart TD
  A[POST /webhooks/whatsapp] --> B{body <= 1 MiB?}
  B -- no --> B1[413]
  B -- yes --> C{X-Hub-Signature-256 valid?<br/>HMAC-SHA256, constant time}
  C -- no --> C1[401 + metric]
  C -- yes --> D[Parse: keep only our phone_number_id]
  D --> E[for each message]
  E --> F{button with apv: prefix?}
  F -- yes --> G[approval.HandleReply]
  F -- no --> H[build message_received<br/>text or unsupported]
  H --> I[TX: insert inbound_messages<br/>touch service window<br/>insert outbox]
  I -- duplicate id --> J[ignore: redelivery]
  G & I & J --> K{all stored?}
  K -- no --> K1[500: Meta retries the batch]
  K -- yes --> L[200]
```

Statuses (delivery receipts) are logged; failures with error codes are logged at warning level.

### 5.3 Approval state machine

```mermaid
stateDiagram-v2
  [*] --> pending: Create (idempotent on subject + key)
  pending --> approved: reply approve<br/>from bound wa_id, before expires_at
  pending --> rejected: reply reject<br/>from bound wa_id
  pending --> expired: reply after expires_at<br/>or expiry sweep (every 30 s)
  approved --> [*]
  rejected --> [*]
  expired --> [*]
  note right of pending
    Reply from another wa_id: ignored, counted
    Redelivered reply (same message id): no-op
    Second reply after decision: "already decided"
  end note
```

Transitions are one SQL statement: `UPDATE approvals ... WHERE id = $1 AND status = 'pending'`,
with the outbox insert in the same transaction. The concurrent-decision test runs 8 deciders and
asserts exactly one winner.

| Parameter | Value | Source |
|---|---|---|
| default / max approval TTL | 15 min / 1 h (min 1 min) | `APPROVAL_TTL`, `APPROVAL_MAX_TTL` |
| assertion lifetime | 15 min from decision | `approval.Service.AssertionTTL` |
| approval id | `apv_` + 128-bit random, base64url | `events.NewID` |
| display sanitisation | control chars removed; payee ≤ 60, account ≤ 24 runes | `sanitizeDisplay` |

### 5.4 Outbound WhatsApp

`whatsapp.Sender` decides the message type from the user's last inbound time (`service_windows`):

| Situation | Free-form allowed? | Sent as |
|---|---|---|
| last inbound < 23 h 55 min ago | yes | `text` / `interactive` buttons |
| otherwise | no | template: `mandate_notification`, `mandate_approval_request` (quick replies carry the same `apv:` payloads), `mandate_link_account` |

`whatsapp.Client` limits: 80 msg/s globally (configurable), 1 per 6 s per recipient with a burst
of 3, up to 3 retries with jittered backoff for throttling and transient Graph errors
(codes 4, 80007, 130429, 131056, 131000, 1, 2; HTTP 429/5xx). Other 4xx errors fail at once.

### 5.5 Gmail connector

* Search: query character allow-list, 1-20 results, metadata fetch per hit.
* Read: `format=full`; text/plain anywhere in the MIME tree, else stripped text/html; ≤ 64 KiB.
* Tokens: `oauth2.Config.TokenSource` per call; a rotated Google refresh token is re-sealed;
  `invalid_grant` returns `ErrNotConnected` (409) so the user is asked to reconnect.

### 5.6 Background loops

| Loop | Interval | Behaviour |
|---|---|---|
| outbox relay | 250 ms idle, back-to-back when the batch is full, backoff to 10 s on error | claims ≤ 100 rows with a 30 s lease, publishes in id order, stops the batch at the first failure |
| approval expiry | 30 s | up to 200 due approvals → `expired` + event |
| purge | 1 h | removes dedupe rows, published outbox rows, decided approvals and stale states older than `RETENTION` (14 d) |

---

## 6. LLD: orchestrator (Python, LangGraph)

### 6.1 Modules

```mermaid
flowchart TB
  app[app.py<br/>FastAPI lifespan wiring] --> consumer & linking & builder & tokens & clients & db
  consumer[events/consumer.py<br/>3 durable pull consumers, DLQ] --> dispatch
  dispatch[events/dispatch.py<br/>event → start/resume run, inbox, run lock, link tickets] --> builder & notifications & db & tokens
  builder[graph/builder.py<br/>StateGraph, edges, retry policy] --> nodes
  nodes[graph/nodes.py<br/>one function per step] --> rules & dlg & notifications & state & llm & clients & tokens & canon
  state[graph/state.py<br/>RunState, Deps]
  notifications[graph/notifications.py<br/>send_notification, refused-reply counter]
  dlg[graph/delegation.py<br/>run and payment certificates, renewal, revocation]
  rules[graph/rules.py<br/>amount, payee match, reference, delegation scopes]
  llm[llm.py<br/>Brain protocol, LangChain + Anthropic, structured output]
  clients[clients/<br/>ServiceClient mTLS + retries, Gateway, Bank, TrustAuthority]
  tokens[security/tokens.py<br/>refresh, RFC 8693, client creds, private_key_jwt]
  linking[security/linking.py<br/>/link/start, /link/callback]
  vault[security/vault.py<br/>AES-256-GCM keyring]
  db[db.py<br/>pools, migrations, links, inbox, advisory locks]
  canon[canon.py]
  tokens --> vault & db
  linking --> tokens & vault & db
```

### 6.2 Run state (`RunState`)

| Field | Set by | Meaning |
|---|---|---|
| `run_id`, `subject`, `wa_id`, `text` | dispatcher | `run_id = "run_" + base64url(SHA-256(event id)[:16])`; doubles as the LangGraph `thread_id` |
| `intent_kind`, `biller_hint` | understand | LLM classification |
| `bill` | find_bill → choose_payee | candidates, then the chosen one |
| `payee`, `mandate_id` | choose_payee | from the bank registry, never from the email |
| `intent`, `intent_hash` | choose_payee | canonical intent and its hash |
| `evaluation` | evaluate | bank agent's policy decision |
| `approval` | request_approval / await_approval | id, status, expiry, assertion |
| `payment` | submit_payment / await_settlement | id, status, receipt, reason |
| `outcome`, `reply` | any terminal path | final label and the text sent to the user |

### 6.3 Workflow graph

```mermaid
stateDiagram-v2
  [*] --> understand
  understand --> find_bill: pay_bill
  understand --> reply: help / status / other
  find_bill --> choose_payee: candidates found
  find_bill --> reply: mail not connected (connect link)<br/>or no valid bill
  choose_payee --> evaluate: registered payee + one active mandate
  choose_payee --> reply: payee not registered / no mandate
  evaluate --> submit_payment: allow
  evaluate --> request_approval: require_approval
  evaluate --> reply: hard deny
  request_approval --> await_approval
  await_approval --> submit_payment: approved (assertion attached)
  await_approval --> reply: rejected / expired
  submit_payment --> await_settlement: accepted / submitted
  submit_payment --> notify_result: already terminal
  submit_payment --> request_approval: approval_required and no assertion yet
  submit_payment --> reply: denied
  await_settlement --> await_settlement: still submitted
  await_settlement --> notify_result: settled / failed / rejected
  submit_payment --> notify_unresolved: unresolved
  await_settlement --> notify_unresolved: unresolved
  notify_unresolved --> await_settlement: user told, still waiting
  notify_result --> [*]
  reply --> [*]
  note right of await_approval
    interrupt(): run is parked in Postgres
    resumed by approval.decided
  end note
  note right of await_settlement
    interrupt(): resumed by payment.status_changed
  end note
```

**Node contracts**

| Node | External calls (token audience / scope) | Idempotency key | Deterministic checks |
|---|---|---|---|
| understand | LLM | n/a | the schema limits output to 4 intents |
| find_bill | gateway `mail:read`; LLM per message (≤ 5) | n/a (reads) | `normalize_amount` (exactly one number, grouping valid, 0 < x < 10¹²); `amount_appears_in` the email |
| choose_payee | bank `payees:read` | n/a | `match_payee`: token overlap with display name, aliases and sender domain; refuses ties (< 0.15 gap); exactly one authorised mandate in the currency |
| evaluate | bank `payments:initiate` | n/a (dry run) | the bank's `intent_hash` must equal ours, otherwise stop |
| request_approval | gateway `approvals:request` | `{run_id}:approval` | the gateway's `intent_hash` must equal ours |
| await_approval | none | n/a | event's `approval_id` and `intent_hash` must match the state |
| submit_payment | bank `payments:initiate` | `{run_id}:payment` | the bank's recorded `intent_hash` must equal ours |
| await_settlement | none | n/a | event's `payment_id` must match |
| notify_result / reply | gateway `notify:send` | `{run_id}:result` / `{run_id}:reply` | recipients come from the token, not the request |

**Retry policy**: every node retries `Transient` errors (network errors, 429, 5xx after 4
in-client attempts) 3 times with 0.5 s initial delay and a backoff factor of 2. **Durability**:
`ainvoke(..., durability="sync")` writes a checkpoint after every step before the next one starts.
A node interrupted mid-way is re-executed, which is safe because of the idempotency keys.

### 6.4 Event dispatch

```mermaid
flowchart TD
  M[JetStream message] --> V{valid CloudEvent?}
  V -- no --> P[PoisonEvent: term + copy to mandate.dlq.orchestrator]
  V -- yes --> S{event id in processed_events?}
  S -- yes --> ACK1[ack: duplicate]
  S -- no --> T[attach traceparent; span]
  T --> R{type}
  R -- message_received --> L{linked wa_id?}
  L -- no --> INV[issue link ticket, send invite]
  L -- yes --> LK[run lock: pg_advisory_lock run_id]
  LK --> ST{checkpoint state?}
  ST -- none --> START[ainvoke initial state]
  ST -- unfinished, no interrupt --> CONT[ainvoke None: continue after crash]
  ST -- finished or waiting --> SKIP[no-op]
  R -- approval.decided / payment.status_changed --> LK2[run lock]
  LK2 --> W{waiting at the right node<br/>for this approval/payment id?}
  W -- yes --> RES[ainvoke Command resume=data]
  W -- no --> SKIP2[no-op: stray or late event]
  INV & START & CONT & SKIP & RES & SKIP2 --> MARK[insert processed_events] --> ACK[ack]
  START & CONT & RES -. exception .-> NAK[nak: redelivered with backoff]
```

Consumers (`events/consumer.py`):

| Durable | Subject | Settings |
|---|---|---|
| `orchestrator-inbound` | `mandate.channel.inbound` | explicit ack, `ack_wait` 120 s, `max_deliver` 10, backoff 1 s → 30 min, `max_ack_pending` 1000, fetch batch 16 |
| `orchestrator-approvals` | `mandate.approval.decided` | same |
| `orchestrator-payments` | `mandate.payment.status` | same; `accepted` events are ignored (the run already has the submit response) |

In-process concurrency is limited by a semaphore (`MANDATE_MAX_CONCURRENCY`, default 32).
Ordering per run is enforced by the run lock, not by the broker.

### 6.5 LLM boundary

* Two structured-output schemas only: `Understanding` and `BillExtraction` (`llm.py`), with field
  length limits.
* Email is wrapped in `<email>` delimiters; the system prompt declares it untrusted and tells the
  model to ignore instructions in it; body ≤ 12 000 chars, user text ≤ 2 000.
* `temperature=0`, `max_tokens=512`, timeout 30 s, 2 retries.
* The model's output never reaches a side effect unchecked (section 6.3, checks column).

---

## 7. LLD: bank agent (C#)

### 7.1 Layers

```mermaid
flowchart TB
  api[Mandate.Bank.Api<br/>Program, BankApp, Endpoints/*, Options, Contracts, Workers] --> app & infra
  infra[Mandate.Bank.Infrastructure<br/>PostgresStore, OpaPolicyEngine, JwtApprovalVerifier,<br/>JwsReceiptSigner, OpenBankingVrpAdapter, JetStreamPublisher, SvidFiles,<br/>TrustAuthorityClient, Delegation/*] --> app
  app[Mandate.Bank.Application<br/>PaymentService, SettlementProcessor, EvidenceService, PaymentEvents, Ports] --> dom
  dom[Mandate.Bank.Domain<br/>PaymentIntent, Payment, Payee, MandateConsent, Policy records]
```

Dependencies point inwards. Domain has no dependencies beyond the BCL; Application depends only on
Domain and logging abstractions; every external system sits behind a port in `Ports.cs` (and
`ITrustAuthorityClient` for the evidence export). One type per file, file name = type name; the
delegation verifier is one partial class split by concern (`DelegationVerifier.cs` runs the rules,
one method per rule; `.Header`, `.Certificate`, `.Claims` and `.Patterns` hold the parsing).
Handlers in `Api/Endpoints/` gate the call, call one application service and map its result.

| Port | Production adapter | Test double |
|---|---|---|
| `IPaymentStore`, `IRegistry` | `PostgresStore` (Npgsql) | `InMemoryStore` |
| `IPolicyEngine` | `OpaPolicyEngine` (HTTP, 2 s timeout, fail closed) | `RegoMirrorPolicy` (checked against real OPA) |
| `IApprovalVerifier` | `JwtApprovalVerifier` + `JwksCache` | `FakeApprovals` |
| `IReceiptSigner` | `JwsReceiptSigner` (ES256) | the same class with a test key |
| `IBankAdapter` | `OpenBankingVrpAdapter` | `ScriptedBank`, `StubHandler` |
| `IEventPublisher` | `JetStreamPublisher` (NATS.Net) | `DiscardPublisher` |
| `ITrustAuthorityClient` | `TrustAuthorityClient` (mTLS, 5 s timeout) | `FakeTrustAuthority` (`EvidenceServiceTests`) |

### 7.2 Submit: order of checks

```mermaid
flowchart TD
  A[POST /v1/payments] --> B[JwtBearer: iss, aud=bank-agent, alg, typ, exp]
  B --> C[policy 'payments': scope payments:initiate]
  C --> D[CallerFactory: sub present, azp in allowed agents]
  D --> E[strict body: only intent, client_reference, approval_assertion;<br/>PaymentIntent.Parse]
  E --> DG{Mandate-Delegation R1-R10:<br/>bundle, revocation list, mTLS peer, token sub}
  DG -- enforce: missing / invalid / revoked --> DG1[403 policy_denied, store untouched]
  DG -- ok, observe, or only expired --> F{Idempotency-Key valid?<br/>client_reference 1-128?<br/>intent.subject == sub?}
  F -- no --> F1[400 / 403]
  F -- yes --> G{key seen?}
  G -- same fingerprint --> G1[200 replay]
  G -- different --> G2[422 idempotency_key_reused]
  G -- new --> H[load payee + mandate for this sub]
  H --> I[verify approval assertion if present:<br/>JWKS, typ, iss, aud, exp, sub, intent_hash, decision, jti]
  I --> J[period spent + prior settled payments]
  J --> K[OPA decision]
  K -- deny --> K1[403 policy_denied + reasons]
  K -- approval needed --> K2[403 approval_required + reasons]
  K -- allow --> L[TX: insert idempotency key, lock mandate row,<br/>re-check period limit, insert payment<br/>approval_jti UNIQUE, insert outbox]
  L -- jti reused --> L1[403 approval_already_used]
  L -- limit raced --> L2[403 exceeds_period_limit]
  L -- ok --> M[202 accepted]
```

The request fingerprint is `SHA-256(intent_hash + "\n" + client_reference)`. The assertion is
left out on purpose, so a retry that adds an approval after `approval_required` is the same
request.

### 7.3 Payment state machine

```mermaid
stateDiagram-v2
  [*] --> accepted: policy allowed, spend reserved
  accepted --> submitted: bank says Pending<br/>or outcome unknown
  accepted --> settled: bank settled immediately
  accepted --> rejected: bank refused (4xx / Rejected)
  accepted --> failed: never sent, and transient errors exhausted (8)<br/>or registry entry removed
  accepted --> unresolved: may have been sent, no answer
  submitted --> settled: poll / resubmit says settled
  submitted --> rejected: bank refused
  submitted --> unresolved: attempts exhausted (40), 23 h passed,<br/>or no poll answered for 6 h
  unresolved --> settled: poll, or operator records the bank's answer
  unresolved --> rejected: poll, or operator records the bank's answer
  unresolved --> failed: operator records that the bank has no such payment
  settled --> [*]
  rejected --> [*]
  failed --> [*]
  note right of accepted
    Spend counts while accepted, submitted, unresolved or settled.
    Rejected or failed releases it automatically.
  end note
```

`Payment.TransitionTo` rejects any other transition; `PostgresStore.UpdateAsync` applies it with
optimistic concurrency (`WHERE version = @expected`). Every terminal transition gets a signed
receipt in the same update, and so does `unresolved` (an interim one); a database CHECK requires a
receipt exactly in those states, and another refuses `failed` for a payment that may have been sent
unless an operator recorded the bank's answer (ADR D35).

| Parameter | Value |
|---|---|
| claim lease | 2 min (`next_attempt_at` pushed forward on claim) |
| poll interval while pending | 10 s |
| retry backoff | 5 s × 2^(n-1), capped at 300 s, + up to 20 % jitter |
| max attempts: never reached the bank / outcome unknown | 8 / 40 |
| pending at the bank longer than | 6 h → logged as `needs reconciliation`, polled every 5 min |
| worker idle sleep / error backoff | 500 ms / 1 s → 10 s |
| bank idempotency key | the payment id (`pay_` + 128-bit random) |
| end-to-end id | 32 hex chars (ISO 20022 Max35Text-safe) |

### 7.4 Policy input and output

The bank agent builds this document for every evaluate and submit call
(`PaymentService.EvaluateAsync`), serialised in snake_case and with nulls omitted:

```json
{
  "now": "2026-11-07T10:00:00Z",
  "actor": { "client_id": "mandate-agent" },
  "subject": "<sub>",
  "scopes": ["payments:initiate"],
  "intent": { "amount_minor": 245000, "currency": "INR", "payee_id": "payee-bescom" },
  "payee": { "registered": true, "status": "active", "prior_payments": 0 },
  "mandate": { "status": "authorised", "currency": "INR", "max_individual_minor": 1000000,
               "period_limit_minor": 5000000, "period_spent_minor": 0, "valid_to": "2027-11-07T00:00:00Z" },
  "approval": { "present": true, "valid": true }
}
```

Every field above must be present with this type, except `mandate.valid_to`, which is omitted for
an open-ended mandate. A missing or mistyped field is the hard denial `malformed_input`: a Rego
comparison against an absent field is undefined, so without this check a deny rule would not fire.

Output `{allow, require_approval, reasons[]}`. Hard denials (approval cannot help):
`malformed_input`, `agent_not_allowed`, `missing_scope`, `currency_not_allowed`, `invalid_amount`,
`payee_not_registered`, `payee_inactive`, `mandate_inactive`, `mandate_currency_mismatch`,
`mandate_expired`, `exceeds_individual_limit`, `exceeds_period_limit`. Approval needed:
`above_auto_approve_limit` (> ₹2,000 by default), `first_payment_to_payee`, `high_period_usage`
(> 80 % of the period limit after this payment). Operators override the thresholds through
`data.mandate_config`.

### 7.5 Open Banking VRP adapter

| Aspect | Implementation |
|---|---|
| Transport | mTLS with the transport certificate (`Bank__VrpTransportCertFile`) |
| Token | `client_credentials`, `private_key_jwt` (PS256, 60 s, random `jti`), cached until expiry - 60 s, cleared on 401 |
| Request signing | detached JWS over the exact body, PS256, `crit` = OB `iat`, `iss`, `tan` |
| Headers | `x-idempotency-key`, `x-fapi-interaction-id`, optional `x-fapi-financial-id` |
| Body | `ConsentId`, consent `Initiation` echoed verbatim, `Instruction` with amount as a string, creditor from the registry, `PaymentContextCode=BillPayment` |
| Status mapping | `AcceptedSettlementCompleted`, `AcceptedCreditSettlementCompleted` → settled; `Rejected` → rejected (reason from `StatusReasonCode`); `Pending`, `AcceptedSettlementInProcess`, `AcceptedWithoutPosting` → pending; anything else → outcome unknown |
| Errors | connection failure, 429, 503 → transient; 5xx or timeout on submit → outcome unknown; on status poll → transient; other 4xx → rejected with `Errors[0].ErrorCode` |

---

## 8. Shared contracts

| Contract | Definition | Enforced by |
|---|---|---|
| Canonical intent + hash | [contracts/canonical-intent.md](../contracts/canonical-intent.md) | `intent-vectors.json`: 8 canonicalisation, 5 valid, 13 invalid cases, run in Go, C# and Python |
| Access tokens, approval assertion, receipt | [contracts/tokens.md](../contracts/tokens.md) | validator tests in each service; the C# suite verifies the assertion the Go suite signed |
| Events | [contracts/events/](../contracts/events/) (envelope + 3 payload schemas) | `validate_samples.py` on samples emitted by the Go and C# tests |
| HTTP APIs | [api.md](api.md) | API-level tests in the gateway and bank agent; the e2e journey |

**NATS stream `MANDATE`**: subjects `mandate.>`, file storage, 3 replicas in production, max age
7 days, duplicate window 2 h, discard old. Created or updated idempotently by the gateway on start.

---

## 9. Data models

Each service owns its database; no service reads another's tables.

### 9.1 Gateway

```mermaid
erDiagram
  approvals {
    text id PK
    text subject
    text wa_id
    text correlation_id
    jsonb intent
    text intent_hash
    jsonb display
    text status "pending|approved|rejected|expired"
    text idempotency_key "UNIQUE(subject, idempotency_key)"
    timestamptz expires_at
    timestamptz prompt_sent_at
    timestamptz decided_at
    text decision_msg_id
  }
  inbound_messages {
    text message_id PK
    text wa_id
    timestamptz received_at
  }
  service_windows {
    text wa_id PK
    timestamptz last_inbound_at
  }
  google_credentials {
    text subject PK
    text sealed_refresh "AES-GCM, AAD=subject"
    text key_id
    text scopes
  }
  oauth_states {
    text state PK
    text subject
    text verifier
    timestamptz expires_at
  }
  notifications {
    text subject PK
    text idempotency_key PK
    text status "sending|sent|failed"
  }
  outbox {
    bigserial id PK
    text nats_subject
    text msg_id UK
    bytea payload
    timestamptz locked_until
    timestamptz published_at
  }
  service_windows ||--o{ inbound_messages : "wa_id"
  approvals }o--|| service_windows : "wa_id"
```

### 9.2 Orchestrator

```mermaid
erDiagram
  identity_links {
    text wa_id PK
    text subject UK
    text sealed_refresh "AES-GCM, AAD=subject"
    text key_id
    timestamptz linked_at
  }
  link_sessions {
    text state PK
    text wa_id
    text verifier
    text nonce
    timestamptz expires_at
  }
  processed_events {
    text event_id PK
    text event_type
    timestamptz processed_at
  }
  checkpoints {
    text thread_id PK "run_id"
    text checkpoint_ns PK
    text checkpoint_id PK
    jsonb checkpoint
    jsonb metadata
  }
  checkpoint_writes {
    text thread_id PK
    text checkpoint_id PK
    text task_id PK
    integer idx PK
  }
  checkpoint_blobs {
    text thread_id PK
    text channel PK
    text version PK
    bytea blob
  }
  identity_links ||--o{ link_sessions : "wa_id"
  checkpoints ||--o{ checkpoint_writes : "thread_id, checkpoint_id"
  checkpoints ||--o{ checkpoint_blobs : "thread_id"
```

The `checkpoint*` tables belong to `langgraph-checkpoint-postgres` and are created by
`AsyncPostgresSaver.setup()`. The saver uses its own small connection pool (dict rows,
autocommit) on the same database.

### 9.3 Bank agent

```mermaid
erDiagram
  mandates {
    text subject PK
    text mandate_id PK
    text status "authorised|revoked|expired"
    text currency
    bigint max_individual_minor
    bigint period_limit_minor
    text period_type "Day|Week|Month"
    timestamptz valid_to
    text debtor_account_ref
    jsonb initiation
  }
  payees {
    text subject PK
    text payee_id PK
    text display_name
    text scheme_name
    text identification
    text status "active|suspended"
    text_array aliases
  }
  payments {
    text id PK
    text subject FK
    text mandate_id FK
    text payee_id
    text client_reference
    jsonb intent
    text intent_hash
    bigint amount_minor
    text end_to_end_id UK
    text approval_jti UK
    text status
    text bank_payment_id
    text reason
    integer attempts
    timestamptz next_attempt_at
    text receipt "required iff terminal or unresolved"
    timestamptz first_sent_at "may have reached the bank"
    text resolved_by
    text bank_reference
    text resolution_key
    text delegation_serial "with parent, header and peer: dispute evidence"
    text approval_assertion
    text creditor_identification "with scheme, name, initiation: settlement snapshot"
    integer decision_evidence_version "with hash and json, required on insert (D36)"
    text bank_response_body "with signature: the bank's signed answer (D40)"
    bigint version
  }
  idempotency_keys {
    text subject PK
    text key PK
    text request_hash
    text payment_id FK
  }
  outbox {
    bigserial id PK
    text msg_id UK
    bytea payload
  }
  mandates ||--o{ payments : "subject, mandate_id"
  payees ||--o{ payments : "subject, payee_id"
  payments ||--|| idempotency_keys : "payment_id"
```

Partial indexes: `payments_due (next_attempt_at) WHERE status IN ('accepted','submitted')`
or unresolved with a bank payment id,
`payments_spend (subject, mandate_id, created_at)` for limit checks, `payments_payee` for
prior-payment counts, `payments_recent (subject, created_at DESC, id)` for the status reader's list (not partial, ADR D39), `outbox_unpublished (id) WHERE published_at IS NULL`.

---

## 10. Failure handling

| Failure | Where | Behaviour | Proven by |
|---|---|---|---|
| Meta redelivers a webhook | gateway | message id dedupe in the same TX as the event | `TestInboundTextBecomesOneEvent` |
| Gateway crashes after commit, before publish | gateway | outbox row stays unpublished; relay publishes on restart | `TestRelayRetriesAfterLeaseAndKeepsOrder` |
| Relay publishes, crashes before marking | any relay | republish dropped by JetStream (`Nats-Msg-Id`, 2 h window); consumer inbox as a second guard | `TestJetStreamDedupesRepublish` |
| NATS down | producers | events accumulate in the outbox; webhooks still return 200 | relay tests |
| Orchestrator crashes mid-run | orchestrator | message not acked → redelivered; run continues from the last checkpoint | `test_transient_failure_resumes_without_double_submit` |
| Orchestrator restarts while waiting for a human | orchestrator | state in Postgres; the resume event works on any replica | `test_paused_run_survives_restart` |
| Two events for one run at once | orchestrator | Postgres advisory lock per run id across replicas | dispatcher design |
| Stray, late or forged-correlation event | orchestrator | resumed only if waiting at that node for that id | `test_redelivery_and_stray_events_are_harmless` |
| Unparseable event | orchestrator | terminated, copied to `mandate.dlq.orchestrator` | `test_poison_events_are_terminated` |
| LLM down or slow | orchestrator | node fails → message nak'd → redelivered with backoff | retry policy |
| OPA down | bank-agent | hard deny `policy_unavailable` | `Fails_closed_when_opa_is_down` |
| Concurrent payments against one limit | bank-agent | mandate row lock + re-check in TX | `Postgres_period_limit_holds_under_concurrency` |
| Bank timeout or 5xx after send | bank-agent | `outcome_unknown`, resubmit with the same key | `Unknown_outcome_resubmits_with_same_key`; e2e recovery from 4 consecutive 500s |
| Bank response cannot be parsed after send | bank-agent | treat as `outcome_unknown`; count the attempt and resubmit with the same key | `Non_string_payment_id_is_outcome_unknown`, `Unparseable_created_body_is_outcome_unknown` |
| Unexpected settlement exception | bank-agent | count it, retry with backoff; at the cap `failed` if nothing was sent, otherwise `unresolved` | `Unexpected_exception_counts_an_attempt`, `Repeated_internal_errors_after_a_send_are_unresolved` |
| Bank never answers | bank-agent | `unresolved` with an interim receipt; the user is told the outcome is not known; an operator records the bank's answer | `A_bank_that_loses_every_reply_never_yields_failed`, `Operator_records_settled_or_rejected_once` |
| Worker crashes after sending, or is down past the bank's idempotency window | bank-agent | the send was recorded first, so it is never failed, and nothing is sent after 23 h | `A_crash_after_sending_is_remembered`, `Nothing_is_sent_after_the_resubmission_window` |
| Two workers claim one payment | bank-agent | `SKIP LOCKED` lease + version check | `Concurrent_workers_process_once` |
| User revokes Google or realm access | gateway / orchestrator | `invalid_grant` → not connected / not linked; user asked to reconnect | `TestRevokedGrantMeansNotConnected`, `test_revoked_refresh_token_means_not_linked` |
| SVID rotation | all | go-spiffe streams updates; file mode reloads on mtime (10 s; the orchestrator before each call) | `spiffetls`, `SvidFiles` in the bank agent and in `clients/base.py` |

---

## 11. Deployment design

### 11.1 Topology

```mermaid
flowchart TB
  subgraph k8s [Kubernetes - namespace mandate, PSS restricted]
    subgraph gwpod [gateway pod x3-30, HPA on CPU]
      gwc[gateway<br/>go-spiffe via CSI socket]
    end
    subgraph orpod [orchestrator pod x2-40, KEDA on consumer lag]
      orh[spiffe-helper<br/>native sidecar]
      orc[orchestrator]
      orh -->|svid files, tmpfs| orc
    end
    subgraph bkpod [bank-agent pod x3-20, HPA on CPU]
      bkh[spiffe-helper]
      bko[OPA 127.0.0.1:8181<br/>policy from ConfigMap]
      bkc[bank-agent]
      bkh --> bkc
      bkc --> bko
    end
    subgraph trpod [trust-authority pod x2+, HPA on CPU]
      trc[trust authority]
    end
    subgraph mcpod [mcp-server pod x2]
      mch[spiffe-helper]
      mcc[mcp-server]
      mch --> mcc
    end
    mon[audit monitor<br/>CronJob, every 10 min]
    otel[otel-collector x2<br/>redact, tail sampling]
    jobs[migrate Jobs<br/>Argo CD PreSync]
  end
  spire[SPIRE server/agent<br/>+ csi.spiffe.io]
  nats[(NATS JetStream<br/>3 replicas)]
  pg[(Managed Postgres<br/>4 databases)]
  kc[Keycloak HA]
  es[External Secrets / KMS]
  spire -.-> gwc & orh & bkh & trc & mch & mon
  es -.->|projected secrets| gwpod & orpod & bkpod & trpod & mcpod
  gwc & orc & bkc & trc --> nats & pg
  gwc & orc & bkc & trc --> otel
  mcc --> bkc
  mon --> trc
```

### 11.2 Kubernetes resources

| Concern | Resource |
|---|---|
| Identity | `ClusterSPIFFEID` (spire-controller-manager): ID from namespace + service account; TTL 1 h |
| Availability | ≥ 2-3 replicas, PDBs (`minAvailable` 2 for gateway and bank-agent, 1 for orchestrator, trust-authority and mcp-server), zone topology spread, `maxUnavailable: 0` rollouts |
| Scaling | HPA on CPU (gateway 65 %, bank-agent 60 %); KEDA `nats-jetstream` for the orchestrator (lag 20 inbound / 50 payments) |
| Network | default-deny NetworkPolicy; explicit paths only; egress to public IPs on 443/587 (pin with an egress gateway) |
| Hardening | non-root, read-only root filesystem, all capabilities dropped, seccomp RuntimeDefault, no service-account token mount |
| Secrets | projected volumes from Secrets managed by External Secrets; `*_FILE` env convention |
| Schema | `migrate` Jobs as PreSync hooks; services also migrate on start under an advisory lock |
| Exposure | three ingresses: `/webhooks/whatsapp`, `/oauth/google/callback` (gateway), `/link/` (orchestrator), `/mcp` and its OAuth metadata (MCP server) |

### 11.3 Delivery pipeline

```mermaid
flowchart LR
  pr[PR / push] --> pol[policy: opa fmt, check, test >= 95 %]
  pr --> gw[gateway: vet, race tests on Postgres + NATS]
  pr --> or[orchestrator: pytest on Postgres]
  pr --> tr[trust authority and libs/go:<br/>vet, race tests on Postgres]
  pr --> mc[mcp-server: mypy, pytest]
  pr --> sec[lint and security:<br/>linters, secret and vulnerability scans]
  gw & tr --> bk[bank-agent: tests on Postgres + real OPA<br/>verifies the gateway's assertion and Go-issued certificates]
  gw & tr & bk --> ct[contracts: validate emitted events]
  pol & or & mc & ct --> e2e[e2e journey on real Keycloak, NATS, OPA]
  e2e --> img[images: buildx, SBOM, provenance,<br/>cosign keyless] 
```

---

## 12. Observability

| Signal | Implementation |
|---|---|
| Traces | OTLP gRPC to the collector. `traceparent` is carried in every CloudEvent, so one trace spans webhook → gateway → NATS → orchestrator → bank-agent → NATS → orchestrator → gateway. Spans: `handle <event type>`, `payments.evaluate`, `payments.submit`, `payments.settle`, plus HTTP client/server spans |
| Metrics (gateway) | `mandate.webhook.messages`, `mandate.webhook.rejected_signatures`, `mandate.approvals.decided{decision}`, `mandate.approvals.foreign_reply`, `mandate.outbox.published`, `mandate.outbox.failed` |
| Metrics (orchestrator) | `mandate_orchestrator_events_total{subject,outcome}`, `mandate_orchestrator_event_seconds{subject}` at `/metrics` |
| Metrics (bank-agent) | `mandate.payments.submissions{outcome}`, `mandate.payments.transitions{to}`, `mandate.policy.decisions{allow,require_approval}` |
| Logs | JSON with `trace_id` / `span_id` (slog, structlog, ASP.NET JSON console); OPA decision logs to the console |
| Privacy | the collector deletes request bodies and hashes `enduser.id` / `wa_id`; services do not log message text or tokens |

Alerts and SLOs are in [operations.md](operations.md).

---

## 13. Configuration reference

All configuration comes from the environment. Secrets use `NAME_FILE` (gateway, orchestrator) or
file-path settings (bank-agent), so they come from mounted files, not literal env values.

| Service | Prefix | Required (main ones) | Defined in |
|---|---|---|---|
| gateway | none | `DATABASE_URL`, `NATS_URL`, `OIDC_ISSUER`, `OIDC_JWKS_URL`, `WHATSAPP_*`, `APPROVAL_SIGNING_KEY`, `CREDENTIAL_KEKS`, `GOOGLE_*`, `SMTP_*`, `LINK_BASE_URL` | `internal/config/config.go` |
| orchestrator | `MANDATE_` | `DATABASE_URL`, `OIDC_*`, `CLIENT_*`, `LINK_*`, `PUBLIC_BASE_URL`, `VAULT_*`, `GATEWAY_URL`, `BANK_URL`; `ANTHROPIC_API_KEY` | `config.py` |
| bank-agent | `Bank__`, `ConnectionStrings__Bank` | `Issuer`, `GatewayJwksUrl`, `ReceiptSigningKeyFile`, `Vrp*`, `NatsUrl` | `BankApp.cs` (`BankOptions`) |
| mcp-server | `MANDATE_MCP_` | `RESOURCE_URL`, `ALLOWED_CLIENTS`, `OIDC_*`, `CLIENT_*`, `BANK_URL` | `services/mcp-py`, `config.py` |

Production guards refuse insecure settings at start-up: `insecure-dev` SVID mode, plaintext SMTP,
non-https link URLs, and secret-based client authentication in the orchestrator.

---

## 14. Extension points

| To add | Where | Notes |
|---|---|---|
| Another bank or rail (UPI AutoPay, e-mandate) | new `IBankAdapter` in `Mandate.Bank.Infrastructure` | map statuses to settled / pending / rejected / unknown; keep idempotency-key semantics |
| Another channel (SMS, Telegram) | gateway: a webhook handler + sender; same `message_received` event with a new `channel` value | the approval binding must use a verified identifier from the IdP |
| Another mail provider (Outlook / Graph) | gateway `mail` package behind the same `/v1/mail` API | credentials stay in the gateway |
| Another task type | orchestrator: new graph nodes after `understand`; new scopes in `configure.py`; policy rules if it moves money | the LLM stays an extractor |
| Another LLM provider | `llm.Brain` implementation | must support structured output |
| Payee sync from the bank | job calling the bank's beneficiary/consent APIs → `PostgresStore.UpsertAsync` | replaces operator `import-registry` |
| Already-paid detection | record the source email id on the payment; check it in `choose_payee` | prevents a second approval prompt for the same bill |

## 15. Agent Trust Layer

Every orchestrator run and every payment gets its own agent certificate from the trust authority
(`services/trust-go`). It adds containment and attribution on top of D3 to D6; it replaces none of
them. Normative contract: [contracts/delegation.md](../contracts/delegation.md). Plan and risks:
[trust-layer/REPORT.md](trust-layer/REPORT.md). ADRs D13 to D27.

### 15.1 Delegation lifecycle

```mermaid
stateDiagram-v2
  [*] --> RunIssued: understand classified the intent (scopes from the fixed table)
  RunIssued --> PaymentIssued: choose_payee validated payee, currency, amount
  PaymentIssued --> PaymentIssued: re-issued after a long wait (pay/n+1)
  RunIssued --> RunRenewed: less than the margin left on resume
  RunRenewed --> PaymentIssued
  PaymentIssued --> Revoked: terminal state (settled, failed, rejected, denied)
  RunIssued --> Revoked: terminal reply, operator, kill switch
  Revoked --> [*]
  RunIssued --> Expired: TTL (30 min)
  PaymentIssued --> Expired: TTL (10 min)
  Expired --> [*]
```

### 15.2 Trust authority internals

Layers: transport (`internal/httpapi`, thin handlers) calls use cases (`internal/issuance`,
`internal/revoke`, `internal/audit`), which use the domain (`internal/policy`, `internal/ca`,
`libs/go/delegation`) and infrastructure (`internal/store`, `internal/events`).

| Package | Responsibility |
|---|---|
| `libs/go/delegation` | verifier R1 to R11 (shared with the gateway through the libs/go module, ADR D28), header codec, claims, kinds (`KindRun`, `KindPayment`), OID shim |
| `internal/issuance` | the issuance use cases: `Admit` (kill switch, rate limits), `PlanIssue` (run or payment, parent verification, the 999 payment cap, policy), `PlanRenewal` (today's policy), `Issue` (sign and store atomically, commit-time refusals) |
| `internal/ratelimit` | per-key token buckets (per workload and per user) with idle eviction, so memory stays bounded |
| `internal/ca` | `Signer` (file now, KMS later), certificate profile, re-signing with the UUID-arc OID |
| `internal/policy` | allow-lists, caps, narrowing against the verified parent; the refusal names and their `Refuse*` constructors |
| `internal/revoke` | authority (D17), subtree resolution, signed numbered list with ETag |
| `internal/audit` | hash chain, verification, RFC 6962 Merkle tree (roots, inclusion and consistency proofs and their verifiers), signed tree heads (ADR D26) |
| `internal/store` | Postgres and memory behind one contract suite; the `Store` interface is composed of role interfaces (`CertificateStore`, `IdempotencyStore`, `RevocationStore`, `AuditLog`, `OutboxQueue`) and each consumer depends on the smallest one; transactional outbox |
| `internal/events` | outbox relay to JetStream |
| `internal/httpapi` | `Server`: internal mTLS listener (peer from the SVID, user from the token) and health listener. Files by resource: `issuance_handlers.go`, `revocation_handlers.go`, `audit_handlers.go`, `wellknown.go`; `mutation.go` is the shared front half of a mutating call (peer, principal, Idempotency-Key, fingerprint, replay) and `json.go` the strict decoder |
| `cmd/trust` | `serve` in named steps: `loadPKI`, `connectNATS`, `buildServer`, `buildRelay`, `internalListener`, `runUntilDone`; `migrate` |

### 15.3 Data model (trust authority, Postgres)

| Table | Key | Content |
|---|---|---|
| `certificates` | `serial` | kind, sub, workload, run_id, parent_serial, issued_at, not_after, DER |
| `idempotency` | `(workload, key)` | request fingerprint, status, stored response |
| `revocations` | `id` | by, value, reason, at, block_until |
| `revoked_serials` | `serial` | revocation id, list number at revocation |
| `revocation_state` | `id = 1` | the monotonic list number |
| `audit_log` | `seq` | decision, actor, run, serial, detail, prev_hash, entry_hash (append-only) |
| `audit_merkle_nodes` | `(level, idx)` | hashes of complete aligned Merkle subtrees, written with the entry that completes them (append-only, migration 0003) |
| `payment_slots` | `(workload, run_id)` | the last `/pay/<n>` number of a run (at most 999) |
| `outbox` | `id` | `io.mandate.trust.revoked.v1` CloudEvents for JetStream |

### 15.4 Consumers

| Consumer | What it does |
|---|---|
| bank agent | verifies R1 to R10 before the store on evaluate, submit, payees, mandates; R11 for payments in OPA; revocation list refreshed every 10 s plus events; fail closed after 30 s |
| orchestrator | issues after classification, binds the payment certificate after validation, renews on resume, revokes at terminal states, attaches the header to every call |
| gateway | verifies R1 to R10 plus the route's scope on mail, approval, connection and notification routes (ADR D24); same revocation cache rules as the bank |
| bank agent, evidence | keeps the verified delegation and approval with each payment; exports evidence version 4 (3 or 2 without the bank's signed answer or a decision record) to operators only (ADR D27, D36, D40) |
| audit monitor (`tools/audit-monitor`) | every 10 minutes, checks the current signed tree head against the last one it stored, with a consistency proof and pinned keys; may read nothing else (ADR D26, D37) |
