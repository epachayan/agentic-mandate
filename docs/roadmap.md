# Roadmap

What is planned next, in rough order. Each item names why it matters and what done means. The
residual risks behind several items are in [security.md](security.md) and
[trust-layer/REPORT.md](trust-layer/REPORT.md).

## Payment outcomes, decision evidence and mappings

Requested by the repository owner on 2026-12-29. One branch per task, collected on the local
integration branch `work/mandate-tasks`; nothing goes to main until all agreed tasks are done.
Tasks 1 and 2 touch the same bank, contract and verifier files, so they run one after the other.
The owner reviews after task 3. Every task follows AGENTS.md: negative tests, a mutation check per
new rule, docs and contracts in the same commit. Sources are public material only.

### Now

| Task | Item | Why | Done when |
|---|---|---|---|
| 1 | An unknown bank outcome is never recorded as failed (ADR first) | the settlement worker signs `failed` or `rejected` for payments the bank may have taken, and can resubmit after the bank's idempotency window | a bank that accepts the payment but loses every reply never yields `failed`; reconciliation moves it to settled or rejected, or to failed only when the bank confirms no payment exists; removing the rule fails a test; no path can pay twice; receipt, events, evidence contract, mandate-verify, user message and runbook agree |
| 2 | Record what decided each payment: policy hash, decision input hash and result, and the model and prompt version of the extraction (D36 proposed) | a dispute can show who authorised a payment, but not which policy or extraction led to it | evidence version 3 binds the values; mandate-verify reports a changed or missing value; old bundle versions still verify; model output still never influences policy (invariant 1); implementation waits for D35 to merge and the owner to accept D36 |
| 3 | OWASP agentic mapping, ASI01 to ASI10 (`docs/owasp-agentic.md`) | an outside reader can see which agentic risks are controlled and which are not | the list is checked against the official OWASP source; each risk names its control and an existing test, or says "not covered"; no compliance claim |

### Next

| Task | Item | Why | Done when |
|---|---|---|---|
| 4 | Verdicts per dispute question in mandate-verify: settled, contradicted or cannot be determined | named pass or fail checks do not say which question they answer, or when the evidence is silent | a test bundle exists for each verdict; existing failures still fail |
| 5 | AP2 mapping, design note only (`docs/ap2-mapping.md`) | show how approval, delegation and receipt relate to a public agent payment protocol | the note lists matches, gaps and a recommendation with links, covers how each handles an unknown outcome and what RFC 9396 would add; no code |

### Later (each needs the owner's go-ahead)

| Task | Item | Why | Done when |
|---|---|---|---|
| 6 | MCP server for Mandate: read-only status first, authorization per tool | other agents could ask about payments without a new integration | the status tool follows the current MCP authorization specification; payment tools only after a review |
| 7 | External evidence: RFC 3161 timestamps on tree heads, the deployed monitor (see Operations), the external bank's response in the bundle | today's evidence rests on Mandate's own keys and clocks | each item is in the evidence contract and checked by mandate-verify |
| 8 | Hostile-custodian demo: bank database or receipt key compromised | shows the limits of the evidence honestly | the demo states what still stands and what cannot be determined |

Not in scope: Ethereum anchoring, a SCITT service, A2A, DPoP, CIBA, Shared Signals.

## Standards alignment (one branch, behaviour-changing)

These were kept out of the structural refactor (ADR D29) so that it stayed a pure refactor.

| Item | Why | Done when |
|---|---|---|
| C2SP signed-note checkpoints for the audit log | interoperate with transparency-log tooling and witnesses instead of a project-specific JWS checkpoint | the trust authority serves C2SP checkpoints; `tools/mandate-verify` and the bank verify them; contracts/evidence.md has a version 4 (version 3 is reserved for task 2 decision evidence) |
| RFC 8785 (JCS) hashing of audit entries | the entry hash should not depend on one implementation's JSON encoding | entry hashes use JCS; Merkle vectors regenerated; an ADR records the migration of existing logs |
| Token-based delegation as an alternative header | many deployments carry delegation in OAuth tokens (RFC 8693 actor claims) rather than X.509 | a decision record compares the two; if adopted, golden vectors for both and the differential test covers both |

## Operations

| Item | Why | Done when |
|---|---|---|
| A deployed audit log monitor | a consistency proof only helps if someone keeps signed tree heads and checks them (docs/operations.md) | a scheduled job stores tree heads and runs `mandate_verify.py consistency`; an alert fires on failure |
| Online intermediate key in a KMS or HSM | the trust authority's `Signer` reads a file today | a KMS-backed `ca.Signer`, with the file signer kept for dev |
| Per-run proof of possession (ADR D19 residual risk) | every run shares the orchestrator's SVID | a decision record and, if adopted, per-run keys bound in the run certificate |

## Before the repository is made public

- CI green on main, including the e2e job.
- Secret scanning and push protection on; main protected (pull requests, required checks).
- Dependabot enabled for Go, Python, .NET, Docker and GitHub Actions.
- Read README.md and docs/trust-layer/REPORT.md as an outside reader would.
