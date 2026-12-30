# Agent Trust Layer: identity, authority and evidence for AI agents that move money

Report on the Agent Trust Layer added to Mandate, a reference system in which an AI agent acts for a
user over WhatsApp, email and a bank. Audience: engineers building agentic workflows, and security
reviewers.

This is a snapshot of the layer as completed in November 2026 (first published in commit `940f0ba`). Test
counts and timings are from that time; the wording of some claims was tightened in December 2026. For
the current state see [security.md](../security.md) (threats and known limits),
[testing.md](../testing.md) and [publication-readiness.md](../publication-readiness.md).

## 1. Summary

AI agents are usually given the identity of the service that hosts them. Every run of an agent then
acts with the same credential, so nothing is narrower than "the agent service". There is also
nothing to revoke when one conversation goes wrong, and nothing that later proves which run did
what, for whom and under which limits.

The Agent Trust Layer closes that gap with a small certificate authority for agents:

- **Per-run identity.** Every agent run gets its own short-lived X.509 certificate. Every payment
  it makes gets a narrower child certificate naming one payee, one currency and one amount ceiling.
- **Authority that can only narrow.** A child can never exceed its parent's scopes, ceiling,
  currency or lifetime. The issuing authority refuses wider requests by name, and every verifier
  checks the rule again.
- **Verification beside every effect.** The bank (together with its policy engine) and the gateway
  (mail, approvals, messages) verify the chain on every call, and in `enforce` mode reject a call that
  fails. Each certificate is bound to the
  calling workload's mTLS identity and to the user's access token.
- **Revocation within 30 seconds.** One run, all of a user's runs, or a whole workload can be
  revoked. The kill switch also blocks new issuance. Verifiers fail closed when their revocation
  list is older than 30 s. Events usually make it faster: 0.2 s in an idle demo, not a guarantee.
- **Tamper-evident audit.** Every certificate issued, renewed or revoked is appended to a hash-chained
  log with an RFC 6962 Merkle tree beside it. Signed tree heads let a monitor that kept earlier ones
  detect a rewrite.
- **Offline dispute evidence.** For any finished payment an operator can export a bundle containing the
  signed approval (when one was needed), the certificate chain, the bank agent's receipt and an audit
  proof. A standalone tool checks with public keys only that they are genuine and agree.

The layer adds containment and attribution on top of controls the system already had: separation
of duties across services, per-call token exchange, SPIFFE mTLS, policy evaluated beside the
money, and signed approvals and receipts. It replaces none of them.

## 2. The system it protects

Mandate's user sends "pay my BESCOM bill" on WhatsApp. The agent reads the bill from Gmail, matches
it to a payee registered with the user's bank, asks for approval on WhatsApp, pays through Open
Banking and sends a signed receipt. Four services cooperate:

| Service | Language | Role | Holds |
|---|---|---|---|
| gateway | Go | WhatsApp, Gmail, approvals, notifications | channel credentials, approval signing key |
| orchestrator | Python (LangGraph) | the agent: understands, plans, calls the others | no money, no channel credentials |
| bank agent | C# | payments, beside an OPA policy engine | Open Banking keys, receipt signing key |
| trust authority | Go | agent certificates, revocation, audit | intermediate CA key, list and checkpoint signing key |

The language model extracts information; it never decides. Payees come only from the bank's
registry, and policy is evaluated beside the money. The trust authority cannot pay: it holds no
approval, receipt or bank key and has no network path to the bank.

## 3. Threats addressed

| # | Threat | Control |
|---|---|---|
| T17 | A stolen or runaway run credential keeps acting | 30 min run and 10 min payment lifetimes; revocation by run, user or workload |
| T18 | A compromised agent widens its own authority | issuance narrows against the parent and fixed caps; every verifier re-checks narrowing; policy hard-denies mismatches |
| T19 | A delegation replayed by another workload or for another user | the certificate is bound to the mTLS peer and to the access token's subject |
| T20 | A stale or withheld revocation list | signed, numbered lists; fail closed after 30 s; JetStream events for speed |
| T21 | Trust authority compromise | it holds no key that can pay or approve. Its caps, allow-lists and audit limit normal issuance only: whoever holds its intermediate key can mint certificates outside them, unlogged. The bank's own registry, mandate, policy and approval checks still apply |
| T22 | Audit tampering | hash chain plus Merkle tree; signed tree heads; consistency proofs for monitors |
| T23 | A leaky kill switch (a revoked user gets new certificates) | revocation by user or workload records a block that issuance consults atomically |
| T24 | A compromised agent reads mail or messages users outside a live run | the gateway enforces the run certificate per route scope |
| T25 | Repudiation, or evidence assembled from mismatched parts | the receipt signs the approval id, the payment certificate serial and the acceptance time; the bundle is cross-checked |
| T26 | The evidence export used to read other users' data | operator only: operator mTLS identity, operator client and a dedicated scope |

Each threat in `docs/security.md` names the tests that prove its control.

## 4. Design

### 4.1 Hierarchy and lineage

```text
Root CA (offline)
  -> Trust authority intermediate (online; CA, pathLen 0)
       -> Run agent certificate        (CA false)
       -> Payment sub-agent certificate (CA false; lineage claim -> one run certificate)
```

The X.509 path is always exactly root, intermediate, agent certificate. No agent holds a signing
key. Spawning a payment sub-agent means asking the trust authority, which checks the parent,
applies narrowing and signs the child itself. Lineage is a signed claim (`parent_serial`), and the
parent certificate travels with the child as evidence. We rejected making run certificates real
CAs. That would put a signing key in the agent, let a compromised agent mint children the
authority never sees, and still leave narrowing unenforced by X.509.

### 4.2 What a certificate says

A critical private extension carries canonical JSON claims:

- `kind`, `sub` (the user), `workload` (the agent's SPIFFE ID), `run_id`;
- `scopes`, drawn from the same vocabulary as the OAuth tokens;
- for payments: `payee_id`, `currency`, `max_amount_minor` and `parent_serial`.

The single URI SAN is a SPIFFE ID derived from the claims, for example
`.../orchestrator/run/<run_id>/pay/1`. The certificate's key is the caller's current mTLS key, so no
separate per-run key exists to steal.

Scopes never come from the model. The model's classification selects a row of a fixed, tested
table, and a pay-bill row grants nothing the deterministic workflow does not already do. The
payment certificate is requested only after code has validated the payee against the registry and
the amount against the bill.

### 4.3 Verification rules

Every consumer applies the same eleven rules, in an order chosen so each rule needs only facts
established before it:

- R1: parse and structure (strict DER, no duplicates, size limits);
- R2: path and certificate profile, including the intermediate's KeyUsage and the agent subject;
- R3: validity, with 30 s leeway;
- R4: signature algorithm (ECDSA P-256 with SHA-256 only);
- R5: one SPIFFE URI SAN;
- R6: the claims extension;
- R7: kind and lineage;
- R8: narrowing;
- R9: revocation of leaf, parent and intermediate, from a fresh list only;
- R10: binding to the mTLS peer and the token subject;
- R11: authorization (scope, payee, currency and amount).

The first failure rejects with a typed reason.

Three independent implementations exist: Go (trust authority and gateway), C# (bank) and a Python
reference. They are held to 152 golden vectors and a differential test over 844 cases, with 0
disagreements. For every rule, removing it must make at least one vector fail.

### 4.4 Where enforcement lives

| Consumer | Enforces |
|---|---|
| bank agent | R1 to R10 before touching the store. R11 and the delegation facts go into the OPA policy input. Failures are hard denials that no approval can override: `delegation_missing`, `_invalid`, `_revoked`, `scope_exceeds_delegation`, and a mismatch of amount, payee or currency ([policy](../../policy/payments.rego)). |
| gateway | R1 to R10 plus the route's scope on mail reads, approval requests, connections and notifications |
| orchestrator | requests certificates, renews them across long approval waits, re-issues payment certificates, attaches the header to every call, and revokes its own run at terminal states |

Each consumer has a rollout mode (`off`, `observe`, `enforce`). Production refuses `off`. It allows
`observe`, which logs failures and rejects nothing, so the properties in section 5 hold only in
`enforce`. The production overlay sets `enforce`.

### 4.5 Revocation and the kill switch

There are two revocation authorities:

- `delegations:revoke`: a workload may revoke its own certificates, by serial or by run.
- `delegations:revoke_any`: the operator, and only the operator, may revoke by user or by workload.

Revoking a run also revokes its payment certificates. A revocation by user or workload also blocks
re-issuance, inside the same lock that issuance takes, so a request racing the kill switch is
refused or revoked. Verifiers refresh a signed, numbered list at most every 10 s, and also read
revocation events from NATS JetStream. In the end-to-end demo, a revoked run was refused at the
bank and at the gateway 0.2 s after the operator's call.

### 4.6 Audit log

Every issue, renewal and revocation commits together with its row. Refusals of authenticated callers
are recorded too, if the store is available; malformed or unauthenticated requests are refused without a
row. Payment policy decisions are not in this log. Each row's `entry_hash` covers the
previous row's hash. Beside the chain sits a Merkle tree over the same entries (RFC 6962 and RFC
9162). The leaf is `SHA-256(0x00 || entry_hash)`, so proving one entry included also proves the
chain behind it. Only complete subtrees are stored, in the append's own transaction, so any root or
proof is computed from O(log n) stored nodes.

Every checkpoint is a signed tree head: tree size and root hash, signed by the trust authority. Two
endpoints serve proofs:

- `GET /v1/audit/inclusion` proves an entry is in a given tree;
- `GET /v1/audit/consistency` proves an older tree is a prefix of a newer one.

A monitor that keeps signed tree heads detects a rewrite of the entries they cover.

### 4.7 Dispute evidence

For a terminal payment the bank, as custodian beside the money, keeps the delegation it verified
and the approval assertion. Its receipt signs `accepted_at` and the payment certificate's serial.

An operator exports an evidence bundle (version 2) containing:

- the intent;
- the gateway-signed approval, when the policy required one;
- the certificate chain;
- the bank agent's receipt;
- an audit segment from the certificates' issuance to just past acceptance, with an inclusion proof
  of its last entry in a fresh signed tree head.

The segment must reach past acceptance plus 60 s, or end at the head of the log. Otherwise a
revocation logged just before the payment could be cut off.

`tools/mandate-verify` checks a bundle offline with public keys and reports each of 15 failure
types by name, for example `intent_mismatch`, `certificate_invalid`, `inclusion_invalid` and
`audit_segment_short`. It also checks two signed tree heads for consistency.

## 5. Security properties

These hold in `enforce` mode, while the gateway, bank agent, registry and policy are not compromised.

- A compromised agent cannot exceed a run's ceiling, widen its scopes, pay a payee its payment
  certificate does not name (a hard deny that no approval overrides), act for another user, or
  replay another workload's delegation.
- Revocation takes effect at the bank and the gateway within the 30 s staleness bound. The demo
  measured 0.2 s with events on an idle stack ([sample](../demo.md)). Revoking a run revokes its
  payment certificates.
- The trust authority holds no key that can pay or approve. Compromising it can yield certificates
  outside its caps and missing from its log. A payment would still need to pass the bank's own
  registry, mandate, policy and approval checks.
- Offline checks with public keys show whether the approval (if one was needed), the delegation and the
  receipt are genuine and agree, and that issuance is in a signed tree head. They authenticate what
  Mandate signed. They do not prove that money moved at the bank, or that the user understood the
  prompt.
- Only operators can export evidence, and the agent's own workload is refused.

## 6. Residual risks

- Within its limits, a compromised agent can still request payments to the user's registered payees
  up to the run's ceiling, and they need the user's WhatsApp approval above the threshold. The
  layer bounds the blast radius; it does not judge intent.
- Certificates are bound to the agent workload's mTLS identity, shared by all its runs. A
  compromised agent host can replay any of its own live delegations until they expire or are
  revoked. Per-run proof of possession is future work; the certificate already records the key.
- During a trust authority outage in enforce mode, users receive no reply. This was chosen over
  letting unauthenticated messages through. A counter
  (`mandate_orchestrator_replies_refused_total`) pages an operator.
- Audit consistency is only as good as its monitoring. Signed tree heads must be stored and checked
  by a party other than the trust authority.
- A verifier that cannot refresh its revocation list refuses everything after 30 s. That is an
  availability cost paid for safety.

## 7. How it was verified

| Area | Evidence |
|---|---|
| Golden vectors | 152 vectors with expected reasons; each rule's removal fails at least one; byte-identical regeneration |
| Cross-implementation | differential test over 844 cases across Python, Go and C#: 0 disagreements |
| Trust authority (Go) | race-detector suite on memory and Postgres stores: issuance, narrowing property tests against an oracle, kill switch under concurrency, revocation snapshot, Merkle tree against an independent implementation (which also reproduces the RFC 6962 reference root), tamper and rewritten-history tests; fuzz targets for the parser and claims |
| Bank agent (C#) | 56 tests: vectors, Go-issued certificate interop, gate modes, revocation cache, replay rule, real OPA against an in-process mirror, operator-only evidence export |
| Orchestrator (Python) | 85 tests: scope table against adversarial model output, header on every call, renewal, re-issue, trust outage in observe and enforce, refused-reply counter |
| Policy (Rego) | a test per hard deny, the mode gate, coverage at least 95 % |
| Evidence verifier | 35 tests: one broken bundle per failure type, RFC 9162 verifiers on independent vectors, Go-served proofs |
| End to end | four real services over mTLS with Postgres, NATS, OPA and Keycloak: the 14-step user journey plus 11 trust-layer attack steps, each refusal asserted by its exact name |
| Demo | rogue-agent containment (`make demo`): normal payment and evidence, over-ceiling and wrong-payee refusals, operator revocation, dispute check |

The project held one rule throughout: a check that cannot fail is a defect. For every new
verification rule, the rule was removed and a named test was shown to fail. Where a mutation
survived, the missing test was written; this happened four times in the Merkle verifiers.

## 8. How it was built

The layer was built by AI coding agents working under written rules. Claude Code built the design,
the contracts and all four services, and later completed the extension phases. OpenAI Codex
oriented itself on the code and wrote an independent security review. The owner approved each phase
plan and decided every open question. The method may be useful to others:

- **One rules file** for both agents, containing the invariants and the hard rules:
  never weaken a check to get green, never edit existing tests to pass, no secrets in files,
  contracts and docs in the same commit.
- **Contracts and golden vectors first.** Every verifier was written against a fixed oracle, so
  independent implementations could disagree only visibly.
- **Phase prompts with skip checks**, so a phase could be resumed or repeated without redoing work.
- **Independent reviews.** Two security reviews raised findings, merged into 27 tracked items
  (CXR-01 to CXR-27). All were fixed, and the strict readings were
  recorded as ADR D23.
- **ADRs for every deviation** (D13 to D27) and a running handoff log of what changed, the commands
  run and their results (kept with the development history, not in this repository).

Scale: about 80 commits and 35,000 lines across four services, contracts, policy, deployment and
documentation.

## 9. Out of scope and next steps

- Cross-organisation federation and a public CA.
- Per-run proof of possession.
- Hardware-backed keys (HSM or KMS) for the intermediate. A `Signer` interface is in place.
- An audit monitor outside the cluster. One runs inside it (ADR D37).
- Performance under load. The timings above come from an idle end-to-end stack.
- Continuous integration on the public repository, and an external review before production use.

## 10. Where to look

| Topic | File |
|---|---|
| Wire contract (certificates, header, rules, API, audit) | [delegation.md](../../contracts/delegation.md) |
| Evidence bundle | [evidence.md](../../contracts/evidence.md) |
| Decisions and trade-offs | [decisions.md](../decisions.md) (D13 to D27) |
| Threats and the tests behind them | [security.md](../security.md) (T17 to T26) |
| Acceptance scenarios mapped to tests | [testing.md](../testing.md) |
| Runbooks: revocation, kill switch, audit monitoring, evidence export | [operations.md](../operations.md) |
| Demo script | [demo.md](../demo.md) |
| Trust authority | [services/trust-go](../../services/trust-go) |
| Offline verifier | [tools/mandate-verify](../../tools/mandate-verify) |

Reproduce: `make test` for every unit-level suite, `make e2e` for the journey, `make demo` for the
demo. On Windows, use `./tests/e2e/rancher.ps1 -Full`.
