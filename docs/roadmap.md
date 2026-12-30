# Roadmap

What is planned next, in rough order. Each item names why it matters and what done means. The
residual risks behind several items are in [security.md](security.md) and
[trust-layer/REPORT.md](trust-layer/REPORT.md).

## Payment outcomes, decision evidence and mappings

Requested by the repository owner on 2026-12-29. One branch per task, collected on the
integration branch `work/mandate-tasks`; nothing goes to main until all agreed tasks are done.
Tasks 1 and 2 touch the same bank, contract and verifier files, so they run one after the other.
The owner reviews after task 3. Every task follows AGENTS.md: negative tests, a mutation check per
new rule, docs and contracts in the same commit. Sources are public material only.

### Status (2026-12-30)

"Merged" means merged into `work/mandate-tasks`, not into main. Whoever merges a branch updates its row in
the same merge.

| Task | Status | Branch | What is left | Who acts next |
|---|---|---|---|---|
| 1 Unknown bank outcome (D35) | merged, reviewed | `feat/task-1-unresolved-outcome` | nothing | nobody |
| 2 Decision evidence (D36), bank agent, policy bundle, contracts, verifier | merged, reviewed by both | `feat/task-2-decision-evidence`, `fix/task-2-review` | nothing | nobody |
| 2 Decision evidence (D36), orchestrator | merged, reviewed | `feat/task-2-extraction-claim` | nothing | nobody |
| 3 OWASP mapping | merged; rechecked after tasks 2 and 4 | `docs/task-3-owasp-agentic`, `docs/recheck-after-d35`, `docs/recheck-after-d36` | nothing | nobody |
| 4 Verdicts per question (D38) | merged, reviewed by both | `feat/task-4-verdicts`, `fix/task-4-review` | nothing | nobody |
| 5 AP2 mapping | merged | `docs/task-5-ap2-mapping` | nothing | nobody |
| 6 MCP server, read-only (D39) | merged, reviewed; Codex's connection-pool fix added | `feat/task-6-mcp-server`, `fix/final-review` | paying over MCP needs its own decision | nobody |
| 7 Audit log monitor (D37) | merged, reviewed | `feat/audit-monitor` | fixes below | see next row |
| 7 Monitor review fixes, `make e2e` exit status | merged, reviewed | `fix/monitor-review` | nothing | nobody |
| 7 Monitor trial in a cluster | merged, reviewed; it worked, and found that the operator Job had no network access (fixed) | `fix/cluster-trial` | nothing | nobody |
| 7 External bank's signed answer (D40) | merged, reviewed; Codex's reviews found that the live check ignored amount and payee, and then an unsafe fallback for old payments; both fixed | `feat/task-7-bank-response`, `fix/bank-response-terms`, `fix/bank-terms-review` | a trial against a real bank's signatures | owner, before real use |
| 7 Timestamps on tree heads | deferred ([draft](drafts/external-evidence.md)) | none | the owner chooses a timestamp authority | owner |
| Refuse a log that ends before the payment was accepted (D38) | merged, reviewed | `fix/log-head-before-acceptance` | nothing | nobody |
| Two faults that would have stopped a production deployment, both already on main: the orchestrator read its certificate only at start-up; the production settings had names no pod asked for | merged, reviewed; Codex's connection-pool fix added | `fix/orchestrator-svid-reload`, `fix/production-config-names`, `fix/final-review` | nothing | nobody |
| 8 Hostile-custodian demo | merged, reviewed | `feat/task-8-hostile-custodian` | nothing | nobody |
| Go 1.27.5 and x/net v0.64.0 (reported vulnerabilities) | merged, reviewed | `fix/go-1.27.5` | nothing | nobody |
| RFC 8693 comparison (`docs/drafts/delegation-tokens.md`) | merged; owner decided to keep certificates | `docs/rfc8693-comparison` | nothing | nobody |
| README and report read as an outside reader | merged | `docs/outside-reader-fixes` | nothing | nobody |

Before the one merge to main: every row above merged or deferred by the owner, a full run and `make lint`
and `make audit` on `work/mandate-tasks`, and the owner's approval.

Reviews, 2026-12-30: Codex reviewed tasks 2 and 4 and Claude Code reviewed Codex's fixes, adding one (no
corrupted bundle stops mandate-verify). The owner then gave the go-ahead for tasks 6, 8 and the rest of 7, for a
trial of the monitor in a test cluster, and for keeping certificates (no token-based delegation). All of it is done
except the timestamps, which wait for the owner's choice of an authority.

Final checks, 2026-12-30: on `9a75f45`, which holds every branch above, the full run passed (12 of 12 suites, live journey
and both demos included), and lint, vulnerability scans, alert tests and the Kubernetes rendering were clean. Since then
only documents, the CI configuration, the .NET SDK pin (`global.json`) and four lines of bank test code have changed. GitHub's
own checks passed on `66f2121`, the end-to-end journey included; their first run had failed because the runner used .NET 11
and an older Go 1.27 patch. Codex's final review
(2026-12-30, at `1973df7`) then led to code changes in the bank agent, the orchestrator and the MCP server
(`fix/final-review`, `fix/bank-response-terms`). The full run and GitHub's checks passed again on `865e93f`. After that only the
registry fallback for old payments was removed (`fix/bank-terms-review`). GitHub's checks have to pass on the last commit
before the merge to main.
The sections "Standards alignment", "Operations" and "Before the repository is made public" below are not part of
this merge.

### Now

| Task | Item | Why | Done when |
|---|---|---|---|
| 1 | An unknown bank outcome is never recorded as failed (ADR first) | the settlement worker signs `failed` or `rejected` for payments the bank may have taken, and can resubmit after the bank's idempotency window | a bank that accepts the payment but loses every reply never yields `failed`; reconciliation moves it to settled or rejected, or to failed only when the bank confirms no payment exists; removing the rule fails a test; no path can pay twice; receipt, events, evidence contract, mandate-verify, user message and runbook agree |
| 2 | Record what decided each payment: policy hash, decision input hash and result, and the model and prompt version of the extraction (ADR D36) | a dispute can show who authorised a payment, but not which policy or extraction led to it | evidence version 3 binds the values; mandate-verify reports a changed or missing value; old bundle versions still verify; model output still never influences policy (invariant 1); no authority depends on the extraction claim |
| 3 | OWASP agentic mapping, ASI01 to ASI10 (`docs/owasp-agentic.md`) | an outside reader can see which agentic risks are controlled and which are not | the list is checked against the official OWASP source; each risk names its control and an existing test, or says "not covered"; no compliance claim |

### Next

| Task | Item | Why | Done when |
|---|---|---|---|
| 4 | Verdicts per dispute question in mandate-verify: settled, contradicted or cannot be determined | named pass or fail checks do not say which question they answer, or when the evidence is silent | a test bundle exists for each verdict; existing failures still fail |
| 5 | AP2 mapping, design note only (`docs/ap2-mapping.md`) | show how approval, delegation and receipt relate to a public agent payment protocol | the note lists matches, gaps and a recommendation with links, covers how each handles an unknown outcome and what RFC 9396 would add; no code |

### Later (go-ahead given on 2026-12-30)

| Task | Item | Why | Done when |
|---|---|---|---|
| 6 | MCP server for Mandate: read-only status first (done, ADR D39), authorization per tool | other agents could ask about payments without a new integration | the status tool follows the current MCP authorization specification; payment tools only after a review |
| 7 | External evidence: RFC 3161 timestamps on tree heads, the deployed monitor (done, ADR D37), the external bank's response in the bundle (done, ADR D40) | today's evidence rests on Mandate's own keys and clocks | each item is in the evidence contract and checked by mandate-verify |
| 8 | Hostile-custodian demo: bank database or receipt key compromised | shows the limits of the evidence honestly | the demo states what still stands and what cannot be determined |

Not in scope: Ethereum anchoring, a SCITT service, A2A, DPoP, CIBA, Shared Signals.

## Standards alignment (one branch, behaviour-changing)

These were kept out of the structural refactor (ADR D29) so that it stayed a pure refactor.

| Item | Why | Done when |
|---|---|---|
| C2SP signed-note checkpoints for the audit log | interoperate with transparency-log tooling and witnesses instead of a project-specific JWS checkpoint | the trust authority serves C2SP checkpoints; `tools/mandate-verify` and the bank verify them; contracts/evidence.md has a version 5 (3 is the decision evidence, 4 the external bank's signed answer) |
| RFC 8785 (JCS) hashing of audit entries | the entry hash should not depend on one implementation's JSON encoding | entry hashes use JCS; Merkle vectors regenerated; an ADR records the migration of existing logs |
| Token-based delegation as an alternative header | many deployments carry delegation in OAuth tokens (RFC 8693 actor claims) rather than X.509 | a decision record compares the two; if adopted, golden vectors for both and the differential test covers both |

## Operations

| Item | Why | Done when |
|---|---|---|
| Online intermediate key in a KMS or HSM | the trust authority's `Signer` reads a file today | a KMS-backed `ca.Signer`, with the file signer kept for dev |
| Per-run proof of possession (ADR D19 residual risk) | every run shares the orchestrator's SVID | a decision record and, if adopted, per-run keys bound in the run certificate |

## Before the repository is made public

- CI green on main, including the e2e job.
- Secret scanning and push protection on; main protected (pull requests, required checks).
- Dependabot enabled for Go, Python, .NET, Docker and GitHub Actions.
