# Contributing

Thanks for your interest in Mandate. Issues and pull requests are welcome.

## Before you start

- For anything beyond a small fix, open an issue first to agree on the approach.
- Security problems go through [SECURITY.md](SECURITY.md), never a public issue.
- Read [docs/architecture.md](docs/architecture.md) and [docs/security.md](docs/security.md).
  Changes must keep the core invariants: the model extracts but never decides, payees come only
  from the bank's registry, policy is evaluated beside the money, and every payment is idempotent.

## Development

Build and test instructions are in the [README](README.md#build). Each service also has its own
README. A pull request should pass:

| Area | Command |
|---|---|
| Shared Go module | `GOWORK=off go test -race ./...` in `libs/go` |
| Gateway (Go) | `go vet ./... && go test -race ./...` in `services/gateway-go` |
| Trust authority (Go) | `go vet ./... && go test -race ./...` in `services/trust-go` |
| Orchestrator (Python) | `pytest -q` in `services/orchestrator-py` |
| MCP server (Python) | `pytest -q` in `services/mcp-py` |
| Bank agent (.NET) | `dotnet run --project tests/Mandate.Bank.Tests` in `services/bank-agent-cs` |
| Policy (Rego) | `opa fmt --fail policy && opa test --coverage --threshold 95 policy/payments.rego policy/payments_test.rego` |
| End to end | `./tests/e2e/rancher.ps1 -Full` (Windows) or see [tests/e2e/README.md](tests/e2e/README.md) |

| Static checks | `make lint` (ruff, mypy, golangci-lint, dotnet format) and `make audit` (govulncheck, pip-audit, NuGet) |

CI runs all of these on every pull request and on every branch push.

## Code structure and naming (ADR D29)

Every service has the same layers, and dependencies point inwards:

| Layer | Go (trust-go, gateway-go) | C# (bank agent) | Python (orchestrator) |
|---|---|---|---|
| Transport: parse, call one use case, map the result | `internal/httpapi` (`Server`, one file per resource) | `Api/Endpoints/*` | `app.py`, `events/` |
| Use cases | `internal/issuance`, `internal/revoke`, `internal/approval` | `Application/*` (`PaymentService`, `EvidenceService`) | `graph/nodes.py`, `graph/delegation.py` |
| Domain rules | `internal/policy`, `libs/go/delegation` | `Domain/*`, `Infrastructure/Delegation/*` | `graph/rules.py`, `canon.py` |
| Infrastructure | `internal/store` (role interfaces), `internal/events` | `Infrastructure/*` behind ports | `clients/`, `db.py` |

Rules:
- Handlers hold no business rules. A rule a handler needs belongs in a use case that has its own
  unit tests.
- Depend on the smallest interface: a consumer names the store role it uses (`CertificateStore`,
  `ApprovalStore`, ...), not the whole store.
- Go: files grouped by resource; a function longer than about 60 lines is split into named steps
  unless it is a flat table (configuration, a route list). Every exported identifier has a doc
  comment (golangci-lint revive enforces it).
- C#: one type per file, file name = type name; public members documented.
- Python: type hints everywhere; mypy passes.
- Names say what something does. No single-letter fields, no `kw`, `c` or `dlg`-style aliases
  for public names, no `Cert` or `Idem` abbreviations.
- JSON field names and wire formats never change in a refactor; the golden vectors and the
  differential test are the check.

### Glossary (used in identifiers; JSON names stay as the contracts define them)

| Term | Meaning | Not |
|---|---|---|
| Certificate | an agent certificate the trust authority issued (run or payment) | Cert, Issued |
| Serial | a certificate serial as lowercase hex (`serial_hex`) | |
| Subject | the user (token `sub`; JSON keeps `sub`) | Sub |
| Workload | the SPIFFE ID of a service | |
| Peer | the mTLS caller of a request (a workload) | |
| Delegation | the `Mandate-Delegation` header: leaf, optional parent, intermediate | |
| Refusal | the trust authority declines to issue or revoke (`policy.Refuse*`) | Denial |
| Rejection | a verifier rejects a delegation (rules R1 to R11) | |
| Revocation list | the signed, numbered list of revoked serials | CRL |

## Pull requests

- Keep changes focused, with tests for new behaviour.
- If you change an event or API, update the schema in `contracts/` and the docs in the same PR.
- Never commit secrets, keys or certificates. Test material is generated at run time.

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE), the same licence as the project.
