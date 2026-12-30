# AGENTS.md - working rules for AI coding agents in this repository

Read by Codex directly and imported by CLAUDE.md for Claude Code. It is the single source of truth
for agent rules; human contributors follow the same rules through CONTRIBUTING.md.

## What this repo is
Mandate: a reference system for an AI agent that acts for a user over WhatsApp, email and a bank.
Five services and their shared code:

| Path | What | Language |
|---|---|---|
| `services/gateway-go` | channel gateway: WhatsApp webhooks, Gmail, SMTP, human approvals | Go |
| `services/orchestrator-py` | the agent: a LangGraph workflow (the model extracts, code decides) | Python |
| `services/bank-agent-cs` | the bank agent: payments, payee registry, OPA policy beside the money | C# |
| `services/trust-go` | the trust authority: agent certificates, revocation, audit log | Go |
| `services/mcp-py` | the MCP server: other agents read payment status; it cannot pay (ADR D39) | Python |
| `libs/go` | Go code the gateway and the trust authority share (ADR D28) | Go |
| `contracts/` | wire contracts, schemas, golden vectors and the reference verifier | JSON, Python |
| `policy/` | OPA policy for payments | Rego |
| `deploy/`, `tests/e2e/`, `tools/` | Kubernetes and compose, the end-to-end journey and demo, mandate-verify, audit-monitor | |

Infrastructure: Keycloak, OPA, NATS JetStream, Postgres, SPIFFE/SPIRE mTLS.

Read before changing anything: README.md, docs/architecture.md, docs/security.md,
docs/decisions.md (all ADRs), and CONTRIBUTING.md "Code structure and naming" (ADR D29).

## Status
- The Agent Trust Layer is complete: a certificate authority for agents (root, trust-authority
  intermediate, run agent, payment sub-agent) with scope narrowing, revocation (kill switch), a
  hash-chained and Merkle-tree audit log, dispute evidence, and verification in every service.
  Normative: contracts/delegation.md, contracts/evidence.md, ADRs D13 to D27. Outcome and residual
  risks: docs/trust-layer/REPORT.md.
- The structural refactor is complete (ADRs D28 and D29): shared libs/go, one layering and one
  naming glossary in every service, linters enforced in CI.
- Current work: docs/roadmap.md, "Status". It says what is merged, on which branch the rest is and what it
  waits for. Everything is collected on the branch `work/mandate-tasks`, also on GitHub; the owner approves one merge
  from it to main. Take items from the roadmap; do not invent requirements. Update the status row with your
  merge.

## Invariants you must not break (from CONTRIBUTING.md and docs/decisions.md)
1. The model extracts; it never decides. No LLM output may influence scopes, ceilings, payees or
   policy. Delegation scopes come from a fixed, tested mapping in code (graph/rules.py).
2. Payees come only from the bank registry.
3. Policy is evaluated beside the money (bank agent + OPA). Fail closed.
4. Every payment is idempotent end to end. New mutating calls take an Idempotency-Key.
5. Each service holds only its own secrets. The trust authority must not hold approval, receipt or
   Open Banking keys, and must not be able to pay.
6. Production start-up refuses insecure settings (delegation mode unset or "off", dev SVIDs,
   plaintext).

## Hard rules
- Work on a feature branch. Never commit to main. Never push unless told.
- Never commit secrets, private keys or certificates as files. .gitignore excludes *.pem, *.key,
  *.p12. Test certificates for golden vectors are embedded as strings inside JSON.
- Use no real credentials and no real bank, WhatsApp or Gmail accounts. Fakes live in
  tests/e2e/world.py.
- This is a personal project. Do not import or copy any employer code or documents.
- Do not edit existing tests to make them pass. If an existing test must change, explain why in
  the commit message and the pull request.
- Do not weaken a check to get green. A check that cannot fail is a defect: for each new
  verification rule, show the test failing when the rule is removed (mutation check).
- The three delegation verifiers (contracts/tools, libs/go/delegation, the bank's
  Infrastructure/Delegation) must agree: change all three together, add golden vectors, and keep
  `delegation_diff.py` at 0 disagreements.
- Contract changes (events, tokens, API) update contracts/ and docs/ in the same commit.
- Follow CONTRIBUTING.md "Code structure and naming" (ADR D29): thin handlers over use cases, the
  smallest store role interface, the glossary names, doc comments on exported identifiers.
- Plain ASCII punctuation in code, docs and commit messages. No em dashes.

## Commands (run from repo root unless noted)
| Area | Command |
|---|---|
| Policy | `make policy` |
| Shared Go module | `make libs-go` |
| Gateway | `make gateway` (MANDATE_TEST_PG_DSN, MANDATE_TEST_NATS_URL for integration tests) |
| Trust authority | `make trust` (MANDATE_TEST_PG_DSN for the Postgres store tests) |
| Bank agent | `make bank` (MANDATE_TEST_PG, MANDATE_TEST_OPA_URL for integration tests) |
| Orchestrator | `make orchestrator` (MANDATE_TEST_PG_URL) |
| MCP server | `make mcp` |
| Contracts, vectors, differential | `make contracts`, `make delegation-diff` |
| Everything unit-level | `make test` |
| Static checks | `make lint` (ruff, mypy, golangci-lint, dotnet format), `make audit` |
| End to end | `make e2e` (Linux) or `./tests/e2e/rancher.ps1 -Full` (Windows, Rancher Desktop) |
| Windows build | `./build.ps1 -Test` |

Go builds run with GOWORK=off (the Makefile sets it); go.work is for editors only. Go images build
from the repository root: `docker build -f services/<svc>/Dockerfile .`.

## Definition of done for any task
1. The relevant suites above are green, `make test` is green and `make lint` is clean.
2. New behaviour has tests, including a negative test per rule and a mutation check for each new
   verification rule.
3. Docs and contracts are updated (docs/security.md threat table, docs/decisions.md for any
   trade-off, docs/testing.md test map, the service README).
4. The pull request description says what changed, the commands run and their results, and any
   existing test that changed and why.
5. Commits are small and conventional (`feat(trust): ...`, `test(bank): ...`, `docs: ...`).

## When unsure
Stop and ask, or write the question into the pull request description under "Open questions",
then continue with the safest reading. Do not invent requirements.
