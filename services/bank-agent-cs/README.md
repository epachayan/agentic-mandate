# Mandate bank agent

C# / ASP.NET Core service that sits beside the money. It owns the payee and mandate registry,
evaluates every payment against OPA policy (fail closed), verifies gateway-signed approval
assertions, executes payments through the bank's Open Banking VRP API, tracks them to settlement,
and signs a receipt for every final outcome, and an interim one while an outcome is unresolved.

It pays only **registered payees**, within the **mandate's limits**, and above the auto-approve
threshold only with an approval bound to the exact intent hash. It has no path to the user except
through events.

When a payment is accepted, its creditor and VRP initiation are stored as an immutable settlement
snapshot. The bank also stores the exact canonical OPA input, same-response `mandate`
bundle provenance, decision and locked commit checks in an immutable D36 record. Every interim
or final receipt binds its digest. `extraction_claim` on submit is an orchestrator assertion used
only as evidence; it cannot change the registry, policy input or idempotency fingerprint. The
first send still requires an active payee and authorised, unexpired mandate. If the bank outcome
is unknown, every retry uses the snapshot and original idempotency key rather than
mutable registry data, for at most 23 hours after the first send. A payment that may have reached
the bank is never marked failed without the bank's word: it becomes `unresolved` until a poll or an
operator (`POST /v1/payments/{id}/reconciliation`) supplies the answer (ADR D35). Legacy rows without a snapshot retain registry lookup for a send and need manual
reconciliation if that data is missing. A signed status poll for a legacy row without a saved creditor snapshot cannot
be bound to the account sent earlier; today's registry is not used as a substitute, and the outcome stays open.

## Build and test

```sh
dotnet build
dotnet run --project tests/Mandate.Bank.Tests      # self-contained runner (see docs/decisions.md D11)
```

Integration tests run when these are set (otherwise they skip):

| Variable | Example |
|---|---|
| `MANDATE_TEST_PG` | `Host=localhost;Port=5432;Username=postgres;Database=bank_test` |
| `MANDATE_TEST_OPA_URL` | `http://localhost:8181/` (OPA started in `policy/release` with `--bundle mandate`) |

The interop tests verify approval assertions produced by the gateway test suite, so run the
gateway tests first. For restricted networks see `docs/build-offline.md` (`-p:MandateOffline=true`).

`ApprovalDisplayTests` runs the same code-point sanitising vectors as Go, including a supplementary
character at the cutoff. `DisplaySecurityTests` records display collisions and Unicode rendering
limitations and checks approval consumption independently of equal intent hashes. Reproduce the
UTF-16 and replay mutations with `python tools/publication_mutations.py` from the repository root.
The display comparison binds sanitised strings; it does not establish unique visual identity.
See the [publication report](../../docs/publication-readiness.md).

## Run

```sh
dotnet run --project src/Mandate.Bank.Api                          # serve (default)
dotnet run --project src/Mandate.Bank.Api -- migrate               # apply migrations and exit
dotnet run --project src/Mandate.Bank.Api -- import-registry FILE  # upsert payees and mandates
```

Configuration uses the `Bank__` prefix and `ConnectionStrings__Bank`; secrets are file paths
(`Bank__ReceiptSigningKeyFile`, `Bank__VrpSigningKeyFile`, …). See `BankApp.cs` (`BankOptions`)
and `tests/e2e/run.sh` for a working local example.
Build the policy release after a reviewed Rego or data change with
`python tools/build_policy_bundle.py` from the repository root. `--check` verifies the committed
archive, inventory and bank pins; CI runs it. Set `Bank__ExpectedPolicyHash` and
`Bank__ExpectedOpaVersion` from `policy/release/bank.env`, and mount
`Bank__PolicyInventoryFile=/policy/inventory.json`. Drain old bank writers, apply the migrations (0004 to 0007, docs/operations.md),
deploy the matching immutable bundle and pins together, then start new writers. Old payments keep
their version 2 export; new payments need the version 3 record. With the external bank's response keys
pinned (`Bank__VrpResponseJwksFile`, `Bank__VrpResponseIssuer`), its signed final answer is verified, kept and exported
as version 4 (ADR D40, docs/operations.md).

## Layout

Clean architecture; dependencies point inwards.

| Project | Responsibility |
|---|---|
| `Mandate.Bank.Domain` | `PaymentIntent`, `Payment` state machine and settlement snapshot, `Payee`, `MandateConsent`, policy records |
| `Mandate.Bank.Application` | `PaymentService`, `SettlementProcessor`, `EvidenceService` (with the `ITrustAuthorityClient` port), events, ports, `BankTelemetry` |
| `Mandate.Bank.Infrastructure` | Postgres store, OPA client, JWT approval verifier, JWS receipt signer, Open Banking VRP adapter, JetStream publisher, `SvidFiles`, `TrustAuthorityClient`; `Delegation/`: the verifier (`DelegationVerifier` split by concern: header, certificate reader, claims, patterns, one method per rule R1 to R11), the gate and the revocation cache |
| `Mandate.Bank.Api` | host (`BankApp`, one `Add*` method per concern), `Options/`, `Endpoints/` (health, payments, reconciliation, evidence, registry, payment status for the MCP server (`StatusReaderOnly` keeps that identity to its two read routes, ADR D39), with `RequestContext`, `ProblemResults` and `PaymentRequestReader`), `Contracts/` (response DTOs), background workers |
| `tests/Mandate.Bank.Tests` | domain, service, settlement, Postgres concurrency, real OPA, VRP adapter, HTTP, Go → .NET interop |

Design details: `docs/design.md` §7.
