# Mandate

A reference system for an AI agent that acts on a user's behalf across
**WhatsApp, email and a bank**. It demonstrates payment controls with fake external systems;
production suitability requires deployment review and the limitations in [docs/security.md](docs/security.md).

> On WhatsApp: *"pay my BESCOM bill"* → the agent reads the bill from Gmail, matches it to a payee
> registered with your bank, asks you to approve on WhatsApp, pays through Open Banking, and sends
> a signed receipt by WhatsApp and email.

(BESCOM is the example electricity biller. All accounts and payments here are fakes.)

The model **extracts; it never decides** scopes, ceilings, payees outside the registry or policy.
Its output selects among code-checked candidates: which registered payee a biller name matches,
and which amount printed next to a rupee mark is due. Payees come only from the bank's registry, policy is
evaluated beside the money, approvals are signed by the service that saw the human, and every
payment is idempotent end to end. These controls constrain an orchestrator compromise while the
gateway, bank agent, registry and policy remain trusted. The bank agent holds payment credentials
and is part of the trusted computing base.

The bank agent snapshots the creditor and payment initiation when it accepts a payment, so a retry
sends the same instruction with the same idempotency key even if the payee registry has changed. It
never resends more than 23 hours after the first attempt, because a bank keeps the key for 24 hours. A
payment whose outcome is still unknown then becomes `unresolved`, never `failed`, until the bank's
answer is recorded (ADR D35). This protects one payment from being sent twice. It does not recognise
the same bill in a new request: that is a new payment with its own checks and approval.

On top of that, the **Agent Trust Layer** gives every agent run, and every payment it makes, its
own short-lived X.509 certificate with narrowed scopes and a money ceiling. The ceiling limits each
payment; the bank mandate's period limit controls total spending. The certificate is verified by
the bank and gateway in enforce mode, revocable with a kill switch per user or workload (up to the 30 s
list-staleness bound; about 1 s on the event path), recorded in
an append-only Merkle-tree audit log, and checkable offline as dispute evidence. See the
[report](docs/trust-layer/REPORT.md).

Terms used below:

| Term | Meaning |
|---|---|
| Mandate | the user's existing consent at the bank, with a limit per payment and per period |
| Run | one workflow, started by one user message |
| mTLS, SPIFFE SVID | TLS in which both services prove their identity; an SVID is a service's short-lived certificate |
| OPA | Open Policy Agent, the engine that evaluates the payment rules |

## Services

Three services in three languages, plus a trust authority for the agents themselves and a read-only MCP server for other
agents, joined by proven standards:

| | Language | Role | Holds |
|---|---|---|---|
| [`services/gateway-go`](services/gateway-go) | Go 1.27 | WhatsApp Cloud API, Gmail, SMTP, human approvals | approval signing key, channel credentials |
| [`services/orchestrator-py`](services/orchestrator-py) | Python 3.12+, LangGraph | durable workflow, account linking, LLM extraction | realm refresh tokens, LLM key |
| [`services/trust-go`](services/trust-go) | Go 1.27 | Agent Trust Layer: per-run and per-payment agent certificates, revocation (kill switch), hash-chained audit with a Merkle tree (signed tree heads) | intermediate CA key, revocation-list signing key |
| [`services/bank-agent-cs`](services/bank-agent-cs) | C# / .NET 10 | payee & mandate registry, OPA policy, Open Banking VRP payments, signed receipts | receipt key, Open Banking certificates |
| [`services/mcp-py`](services/mcp-py) | Python 3.12+ | MCP server: another agent asks whether a bill was paid; it cannot pay (ADR D39) | its own client key for Keycloak |

```mermaid
flowchart LR
  U([User on WhatsApp]) <--> G[gateway<br/>Go]
  G -- CloudEvents / NATS JetStream --> O[orchestrator<br/>LangGraph]
  O -- mTLS + scoped token --> G
  O -- mTLS + scoped token --> B[bank-agent<br/>C#]
  B -- CloudEvents / NATS JetStream --> O
  B --> P[OPA policy]
  B -- FAPI-style VRP --> X[(Bank)]
  A([Another agent]) -- MCP, read-only --> MC[mcp server<br/>Python]
  MC -- mTLS + read-only token --> B
  O -. extraction only .-> L[LLM]
  G <--> M[(Gmail)]
```

OAuth 2.1 + PKCE and RFC 8693 token exchange (Keycloak) · SPIFFE/SPIRE mTLS · OPA/Rego ·
CloudEvents on NATS JetStream with transactional outboxes · JWS (ES256/PS256) · RFC 8785
canonical hashing · FAPI-style Open Banking · OpenTelemetry · Kubernetes with HPA/KEDA, PDBs,
NetworkPolicies, restricted pod security · signed images with SBOM and provenance.

## Documentation

| Document | Contents |
|---|---|
| [docs/design.md](docs/design.md) | **The full HLD + LLD**: context, containers, trust boundaries, every flow, per-service internals, state machines, data models, failure handling, deployment, observability (22 diagrams) |
| [docs/architecture.md](docs/architecture.md) | One-page summary: services, sequence diagram, standards, reliability properties |
| [docs/security.md](docs/security.md) | Threat model: each threat, its control, and the test that proves it |
| [docs/owasp-agentic.md](docs/owasp-agentic.md) | OWASP agentic risks ASI01 to ASI10: tested controls, gaps and residual risks |
| [docs/publication-readiness.md](docs/publication-readiness.md) | Public-release review: actual commands, results, mutation evidence, display limitations and outstanding checks |
| [docs/decisions.md](docs/decisions.md) | Why it is built this way and what was traded away |
| [docs/trust-layer/REPORT.md](docs/trust-layer/REPORT.md) | **Agent Trust Layer report**: what was built, the security properties, how it was verified, as of November 2026 ([PDF](docs/trust-layer/Agent-Trust-Layer-Report.pdf) of the original text) |
| [docs/roadmap.md](docs/roadmap.md) | What comes next: standards alignment, operations, the public release checklist |
| [docs/demo.md](docs/demo.md) | Rogue-agent and hostile-custodian demos: the scripts, what they prove and what they do not |
| [docs/trust-layer/](docs/trust-layer/README.md) | Agent Trust Layer index: the report and the contracts |
| [contracts/evidence.md](contracts/evidence.md) | The dispute evidence bundle and how [`tools/mandate-verify`](tools/mandate-verify) checks it offline |
| [contracts/delegation.md](contracts/delegation.md) | Agent certificates, `Mandate-Delegation` header, verification rules R1 to R11 |
| [docs/api.md](docs/api.md) | Internal HTTP APIs |
| [contracts/](contracts/) | Events, tokens, canonical intent and golden vectors |
| [docs/operations.md](docs/operations.md) | SLOs, alerts, runbooks, key rotation |
| [docs/testing.md](docs/testing.md) | Test layers and the end-to-end journey |
| [docs/build-offline.md](docs/build-offline.md) | Building where package registries are blocked |
| [policy/README.md](policy/README.md) | The OPA payment policy, its tests and operator configuration |
| [deploy/README.md](deploy/README.md) | Keycloak realm setup, Kubernetes (kustomize) and compose |

## Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| Go | 1.27.5+ (patched toolchain) | gateway, trust authority, shared Go |
| .NET SDK | 10 | bank agent |
| Python | 3.12+ | orchestrator, contract tools, e2e driver |
| OPA | 1.10.x | policy tests (`build.ps1` downloads it into `.tools/` if missing) |
| Docker or Rancher Desktop | any recent | integration and end-to-end tests |
| C compiler (gcc / MinGW) | any | Go race detector |
| kustomize | 5 | `make k8s` only |

## Build

**Windows (PowerShell):**

```powershell
./build.ps1                       # build gateway, bank and orchestrator; check policy
./build.ps1 -Test                 # ...and run unit, policy and contract tests
./build.ps1 -Test -RenderKubernetes   # ...and render artifacts/kubernetes.yaml (needs kubectl)
```

The script creates `.venv`, restores dependencies, builds the gateway executable, publishes the
bank API, builds the orchestrator wheel and source distribution, and checks the Rego policy.
Outputs go to `artifacts/`. Building requires no running infrastructure. This is a partial check: it
does not cover the trust authority, the shared Go module, the delegation differential or the evidence
tools. For those use the container launcher under [Test](#test).

**Linux / macOS:**

```sh
python3 -m venv .venv && . .venv/bin/activate     # Python 3.12+
pip install -e './services/orchestrator-py[test]' -e './services/mcp-py[test]'  # also covers the contract and evidence tools
make test        # policy, all services, shared Go, contracts, differential and evidence
make k8s         # render the production Kubernetes overlay
```

## Test

Integration tests skip unless their `MANDATE_TEST_*` variables are set (see
[docs/testing.md](docs/testing.md)). Fakes are used only for systems we do not own (WhatsApp,
Google, the LLM API, the bank, SMTP); Postgres, NATS, OPA, Keycloak and SPIFFE mTLS are real.

**Everything, in containers (recommended):** runs every suite against real Postgres, NATS, OPA
and Keycloak, then the full user journey across all five services.

```powershell
# Windows with Rancher Desktop
./tests/e2e/rancher.ps1 -Full     # all suites + journey
./tests/e2e/rancher.ps1           # journey only
```

```sh
# Linux with Postgres, NATS (-js), OPA and Keycloak already running (see tests/e2e/run.sh)
make e2e
```

Logs and results land in `artifacts/e2e/`. See [tests/e2e/README.md](tests/e2e/README.md).
The full launcher runs gateway, trust, bank, orchestrator, MCP server, policy, contracts, differential,
evidence and journey/demo suites. Run `make libs-go` separately for the shared Go module.
Current release-check results, skips and mutation evidence are in
[docs/publication-readiness.md](docs/publication-readiness.md); the suite descriptions below are
not a claim that every integration test ran in every environment.

| Suite | Coverage |
|---|---|
| Policy (Rego) | Payment/delegation denials and malformed input; 95% coverage gate |
| Shared Go | Delegation vectors, per-rule mutations, fuzz seeds, transport and startup rules |
| Gateway (Go) | Approval/display vectors, channel/API flows, memory/Postgres store, JetStream, mTLS and revocation |
| Trust authority (Go) | Issuance, revocation, audit/Merkle proofs, memory/Postgres store and Go-issued interop fixtures |
| Bank agent (C#) | Approval/display and replay, policy, settlement, Postgres concurrency, HTTP, Go interop and delegation |
| Orchestrator (Python) | Deterministic model-output guards, graph durability, account linking and delegation |
| MCP server (Python) | Client tokens, protocol rules, tool answers, token exchange and mTLS to the bank agent |
| Contracts | 152 delegation golden vectors, three-way differential over 844 cases, emitted event schemas and Go certificate interop |
| End to end | User journey, MCP and trust-layer cases across five services over mTLS; separate rogue-agent demo |
| Evidence verifier | Valid and broken v1 to v4 bundles, RFC 9162 inclusion/consistency and Go audit interop |

## Repository layout

```text
contracts/      event schemas, token formats, canonical intent + golden vectors, validators
policy/         payments.rego (+ tests, operator config)            → policy/README.md
services/       gateway-go · orchestrator-py · bank-agent-cs · trust-go · mcp-py (each with Dockerfile, tests, README)
libs/go/        Go code shared by gateway-go and trust-go: delegation verifier, auth, SPIFFE TLS, telemetry
deploy/         keycloak realm setup · k8s (kustomize) · compose    → deploy/README.md
tests/e2e/      PKI generator, fakes for external APIs, launchers, journey driver
.github/        CI: per-service tests on real Postgres/NATS/OPA, contract gate, e2e, signed images
docs/           design, architecture, security, decisions, API, operations, testing, trust-layer report
tools/          mandate-verify: offline evidence and audit-log consistency checks; audit-monitor: scheduled log check
```

## Secrets and configuration

Release scans and their scope are recorded in [docs/publication-readiness.md](docs/publication-readiness.md). All services read configuration from the environment,
and secrets from mounted files (`*_FILE` variables, or file-path settings in the bank agent).
Test keys, SVIDs and certificates are generated at run time by `tests/e2e/pki.py` and `openssl`;
deterministic public certificates are also embedded as strings in golden-vector JSON. Test-only
passwords and synthetic identities are fixtures, not production credentials.
Production values in `deploy/k8s/overlays/production` are `REPLACE_ME` placeholders meant to be
supplied by External Secrets / KMS. Production start-up refuses insecure settings (dev SVID mode,
plaintext SMTP, non-https link URLs, secret-based client authentication).

`.gitignore` excludes keys and certificates (`*.pem`, `*.key`, `*.p12` …), `.env` files, local
state (`deploy/compose/.state/`), build outputs and generated documents (`*.pdf`).

## Before going live

1. Replace the `REPLACE_ME` values in `deploy/k8s/overlays/production`.
2. Provision secrets through External Secrets / KMS.
3. Register the WhatsApp templates `mandate_notification`, `mandate_approval_request` and
   `mandate_link_account`.
4. Onboard with your bank's Open Banking directory (transport and signing certificates).
5. Set up the payee/mandate sync from the bank.
6. Load-test before tuning autoscaling.

See [docs/security.md](docs/security.md) for residual risks.

## Contributing, security and licence

- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md)
- Rules for AI coding agents working in this repository: [AGENTS.md](AGENTS.md) (read by Codex
  directly; [CLAUDE.md](CLAUDE.md) imports it for Claude Code)
- Reporting vulnerabilities: [SECURITY.md](SECURITY.md) (privately, not through issues)
- Licence: [MIT](LICENSE). Copyright (c) 2026 Nitin Stephen Koshy.
