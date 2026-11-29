# Publication readiness review

Review date: 2026-11-29 (Asia/Calcutta). Starting commit:
`7d011de`, branch `release/public-readiness`. At verification completion, before the subsequently
requested local commits and merge, no commit, push, publication, real account or real payment
had been performed. The Medium article was not supplied, so this is a repository review,
not verification of an article draft.

Native tools: Windows/amd64, Go 1.27.0 initially and Go 1.27.4 for patched checks, .NET SDK
10.0.404, Python 3.14.7. The cached Linux runner has Go 1.27.0; its functional infrastructure
tests and the native patched-toolchain tests are reported separately.

## Release decision

Conditional publication readiness: all requested repository test suites completed successfully,
including real infrastructure, differential, policy, end-to-end and demo checks. Native
`make test`, `make lint` and the remediated `make audit` passed; platform failures and skips are
listed below. This supports publication as a reference implementation with documented limits.

Remaining release gates are a fresh build of the updated Go 1.27.4 runner/production images,
current remote CI results and confirmation of GitHub branch protection, secret-scanning/push
protection and private vulnerability reporting. The standalone secret scanner still exits 1
on 152 classified fixture UUIDs; its raw result must not be described as clean or silently
suppressed. Display ambiguity remains an acknowledged security limitation, not a solved identity
problem. This review is not production-deployment approval or an independent security audit.

Raw local evidence is under `artifacts/publication-readiness/`; container suite logs are under
`artifacts/e2e/`. These ignored directories may contain generated test credentials and should
not be published wholesale. This report contains no credentials. Counts below refer to executed
tests or explicitly labelled vector cases; nested subtests are not interchangeable with test
methods, and repeated runs are not added together.

## Files changed and rationale

| File | Change |
|---|---|
| `contracts/testdata/approval-display-vectors.json` | Add the missing supplementary-character cutoff case; both languages consume the same fixture |
| `services/bank-agent-cs/tests/Mandate.Bank.Tests/DisplaySecurityTests.cs` | Three new tests characterise display ambiguity/Unicode behaviour and independently exercise approval consumption with equal intent hashes |
| `tools/publication_mutations.py` | Reproduce two intentional defects in disposable source copies, require the intended failures and restored baseline passes |
| `contracts/tokens.md` | Clarify code points versus UTF-16 units, display ambiguity and separate `jti` consumption |
| `README.md` | Replace production-grade/single-compromise assurances and subsecond revocation guarantee with bounded claims; remove stale suite counts; distinguish fixtures from production secrets |
| `docs/security.md` | Add display ambiguity and hash-independent replay threat entries; identify the bank agent as trusted; describe Unicode/rendering limits |
| `docs/architecture.md` | Align the trust-boundary and revocation summary with the implementation |
| `docs/build-offline.md` | Remove obsolete claims about Go mirror replacements; clarify that offline C# dependency builds are external to this repository |
| `docs/testing.md` | Map new tests and mutation reproduction to their actual scope |
| `docs/decisions.md` | Clarify D30 without changing its protocol or silently adopting a new display policy |
| `services/gateway-go/README.md`, `services/bank-agent-cs/README.md` | Explain the shared vector and the limits of display binding |
| `tests/e2e/Dockerfile.runner` | Change the explicitly pinned Go 1.27.0 runtime to 1.27.4, the highest fix version in this audit |
| `tests/e2e/README.md` | Describe all four services and distinguish real mTLS checks with generated test PKI from deploying SPIRE |
| `.github/dependabot.yml` | Cover trust/shared Go modules and trust/e2e Dockerfiles, which were absent from update monitoring |
| `services/gateway-go/go.mod`, `go.sum`, `services/trust-go/go.mod`, `go.sum` | Upgrade indirect `github.com/klauspost/compress` from v1.20.0 to the reported fixed v1.20.2 |
| `docs/publication-readiness.md` | Record the review, evidence, limitations and release conditions |

No production sanitiser, approval verifier, delegation verifier, payment policy, scope mapping
or store invariant was changed. No existing test assertion or expected result was relaxed.
The new display tests intentionally describe limitations; they do not claim to mitigate them.

## Unicode boundary and mutation evidence

The new vector is `supplementary_character_at_60_code_point_boundary`:

```text
input = "A" repeated 59 times + U+1F50C + "B"
limit = 60 Unicode code points
want  = "A" repeated 59 times + U+1F50C
```

The input has 61 code points and 62 UTF-16 units. The expected result has 60 code points and
61 UTF-16 units. The old BMP-only cutoff cases could not detect this defect.

`tools/publication_mutations.py` copies the C# sources and contracts to a temporary directory.
It first runs the real shared-vector test, changes `return sb.ToString()` to the incorrect
UTF-16-unit slice below, reruns that same test, restores the source and reruns the baseline:

```csharp
var text = sb.ToString();
return text.Length <= max ? text : text[..max];
```

Observed mutant failure (exit 1, 0 passed, 1 failed):

```text
FAIL ApprovalDisplayTests.Sanitising_matches_the_shared_vectors:
supplementary_character_at_60_code_point_boundary:
expected <[59 A characters]\U0001f50c> got <[59 A characters]\ufffd>
```

The C# string contains a split surrogate; its console representation shows U+FFFD. The original
and restored tests each passed (exit 0, 1 passed, 0 failed). The production source was untouched.
An earlier harness attempt failed while printing Unicode through Windows cp1252; that attempt
is retained in `mutations.log` and is not counted as a successful mutation run. The corrected
run is `mutations-final.log` and emits non-ASCII diagnostic characters as escapes.

The second mutation bypasses the in-memory store's `approval_jti` reuse refusal. The new
equal-intent-hash test then fails with `expected <Denied> got <Accepted>` on the second key.
Both baseline and restored runs pass. This mutation verifies the test fake's single-use guard;
it is not a mutation of Postgres's real unique constraint.

## Display-security investigation

The implemented mapping replaces code points below U+0020 and U+007F with spaces, trims the Go
Unicode whitespace set, then retains 60 name code points and 24 masked-account code points.
C# enumerates `Rune`s; Go enumerates runes. Neither uses grapheme clusters.

| Case | Observed behaviour | Security implication |
|---|---|---|
| Same first 60 name code points, different suffixes | Same sanitised name | A display is not an injective mapping of registry identity |
| Different creditor accounts with the same last four characters | Same masked account | Masking can combine with name truncation to make two registered payees indistinguishable |
| `A` + newline + `B` versus `A B` | Both map to `A B` | Control replacement also creates collisions |
| Latin E versus Cyrillic U+0415 | Exact strings differ and are not normalised | A substitution with different strings does not bypass exact equality; visually similar registered names can still mislead a person |
| U+200B, U+200D, U+202E, U+2066, U+FEFF inside text | Preserved | Invisible and bidirectional format characters can affect appearance; no visual-safety filter exists |
| U+0085, U+2028, U+2029 inside text | Preserved, although trimmed at the ends | Unicode line/paragraph separators are not replaced by the C0/DEL-only rule |
| Precomposed e-acute versus `e` + combining acute | Exact strings differ | No canonical normalisation; equivalent-looking text can mismatch |
| Combining sequence crossing the cutoff | Combining mark can be dropped | A code-point limit can split a user-perceived character |

The bank checks signed strings against its own registry entry. This constrains the orchestrator
when the displays differ; it does not distinguish entries whose displays collide. The intent hash
still binds the actual payee id, and unregistered payees remain forbidden. A gateway signature
attests the prompt data the gateway produced, not the client's rendering or human comprehension.
The free-form intent reference is also included in the prompt; this review does not establish
safe rendering for arbitrary reference text. No real WhatsApp-client rendering test was run.
Unicode's [security mechanisms](https://www.unicode.org/reports/tr39/),
[bidirectional algorithm](https://www.unicode.org/reports/tr9/) and
[text segmentation](https://www.unicode.org/reports/tr29/) describe the relevant confusable,
directional-formatting and grapheme concepts. They inform the risk assessment; the tests above
establish Mandate's string behaviour, not conformance to a Unicode security profile.

## Replay protection

These are separate controls:

1. `JwtApprovalVerifier` verifies signature/type/issuer/audience/expiry, subject, decision,
   `intent_hash`, `jti` and display shape; `PaymentService` compares display with the registry.
2. An idempotency key binds the subject and request fingerprint (intent hash plus client
   reference). The same request/key returns its payment; a different request/key reuse conflicts.
3. `payments.approval_jti` is independently UNIQUE in migration `0001_init.sql`.
   `PostgresStore.CreateAcceptedAsync` maps `payments_approval_jti_key` violations to
   `ApprovalReplayed`, rolls back, and `PaymentService` returns `approval_already_used`.

`Approval_consumption_is_independent_of_equal_intent_hashes` explicitly shows: first use accepts;
same-key retry returns the same payment; a new key with the same intent hash and consumed
approval is denied with no additional outbox event; a fresh approval permits that identical
intent under a new key. Intent-hash equality is therefore neither single-use enforcement nor
a global duplicate-payment detector. Existing `One_approval_pays_once` and the Postgres service
integration test exercise the same-hash/new-key refusal too. Database execution results must be
read from the results table, not inferred from source inspection.

## Executed checks

| Check | Actual result | Evidence |
|---|---|---|
| Native `make test`, Go 1.27.0 | Exit 0; every target completed; infrastructure-dependent tests skipped without env vars | `make-test.log` |
| Shared Go, original native race run | 6 tested packages passed; 1 package had no tests; individual counts were not emitted | `make-test.log` |
| Gateway, original native race run | 11 tested packages passed; 1 package had no tests; integration skips are counted separately in the JSON run | `make-test.log` |
| Trust, original native race run | 10 tested packages passed; 4 packages had no tests; integration skips are counted separately in the JSON run | `make-test.log` |
| Go approval suite | 11 top-level tests passed, including the shared-vector test and prompt assertion signing | `go-approval.log` |
| C# approval-display suite | 7 passed, 0 failed, 0 skipped; shared vector loop includes 17 cases | `csharp-display.log` |
| New C# display/replay tests | 3 passed, 0 failed, 0 skipped, including interior Unicode line separators | `display-security-final.log` |
| Full native C# | 82 passed, 0 failed, 7 skipped (89 total methods) | `make-test.log` |
| Native Python | 157 passed, 2 skipped (159 collected), 17 third-party deprecation warnings | `orchestrator.xml`, `python-tests.log`, `make-test.log` |
| Policy | 41/41 passed; coverage 99.6268656716418%, above the 95% gate; fmt and strict check passed | `policy.log` |
| Delegation contract vectors | 152 accepted/rejected as expected, byte-identical regeneration, hostile-size checks passed | `delegation-vectors.log` |
| Delegation rule mutations | Every rule R1 through R11 caught by at least one vector | `delegation-mutations.log` |
| Three-way differential | 844 cases: 152 golden plus 692 mutations; 0 disagreements | `delegation-diff.log`, `make-test.log` |
| Event schema samples | All 6 required generated event samples passed | `make-test.log` |
| Go trust interop | Signed revocation list plus 4 expected delegation verdicts passed | `make-test.log` |
| Merkle vectors | Regenerated identically | `merkle-vectors.log` |
| Offline evidence verifier | 37 passed | `evidence.log`, `make-test.log` |
| New release mutations | Both intended defects killed; four baseline/restoration checks passed | `mutations-final.log` |
| Native lint equivalents | ruff clean; mypy: 26 files clean; golangci-lint: 0 issues in each of 3 modules; dotnet format exit 0 | `make-lint.log`, `native-lint.log` |
| Original vulnerability audit | Go standard-library advisories: 10 reachable in shared Go, 13 in trust, 13 in gateway; Python and NuGet audits reported no known vulnerabilities | `native-audit.log` |
| Final Go vulnerability audit | Go 1.27.4 plus compress v1.20.2: no vulnerabilities reported in all 3 modules, including verbose package/module results | `audit-final-*.log` |
| Patched shared Go race run | 30 top-level functions passed, 640 nested passes, 0 test skips/failures | `patched-libs-go.jsonl` |
| Patched gateway race run, final manifests | 58 top-level passes, 2 skips; 101 nested passes, 0 failures | `final-gateway.jsonl` |
| Patched trust race run, final manifests | 77 top-level passes, 2 skips; 102 nested passes, 0 failures | `final-trust.jsonl` |
| Final `make audit` with Git Bash shell override | Exit 0; Go modules, Python resolution and transitive NuGet audit reported no known vulnerabilities | `make-audit-final.log` |
| Final `make lint` with Git Bash shell override | Exit 0; all constituent checks passed | `make-lint-final.log` |
| Final formatting/diff review | `dotnet format --no-restore`, repository ruff and `git diff --check` passed after the final test documentation edits | `format-final.log`, command output |
| Full Linux shared Go race run | 30 top-level passes, 640 nested passes, 0 failures/skips | `artifacts/e2e/logs/libs-go.log` |
| Full Linux gateway race/integration run | 60 top-level passes, 111 nested passes, 0 failures/skips; real Postgres and JetStream | `full-suites/gateway.log` |
| Full Linux trust race/integration run | 79 top-level passes, 111 nested passes, 0 failures/skips; real Postgres store branches | `full-suites/trust.log` |
| Full Linux C# | 89 passed, 0 failed, 0 skipped, including OPA, Postgres replay/concurrency/evidence and JetStream | `full-suites/bank.log` |
| Full Linux Python | 159 passed, 0 skipped, including both Postgres tests | `full-suites/orchestrator.log` |
| Full Linux policy/contracts/differential/evidence | All passed: 41 policy tests with coverage gate; 152 vectors plus R1-R11 mutations; 6 schemas; trust/Merkle interop; 844 differential cases with 0 disagreements; 37 evidence tests | `full-suites/*.log` |
| Complete end-to-end journey | Exit 0; 25 logged check milestones, including enforce gates, evidence, expiry/renewal, audit checkpoint and principal blocking | `full-suites/journey.log` |
| Rogue-agent demo | Exit 0; 14 core journey milestones repeated, then all 4 demo phases (a)-(d) passed | `full-suites/demo.log` |
| Full wrapper result | Exit 0; all 10 `full.sh` suite entries PASS, plus the separately run shared Go suite | `cached-full.log`, `artifacts/e2e/suites.tsv` |

`full-suites/` above is under `artifacts/publication-readiness/`. These per-suite transcripts were
extracted from the saved combined output, normalising terminal line endings/ANSI formatting.
The launcher reuses `artifacts/e2e/logs/gateway.log`, `trust.log`, `bank.log` and `orchestrator.log`
for running services during the journey, overwriting earlier suite output; those operational
logs were not used to invent zero-test counts. Pre-existing e2e artifacts were moved to
`artifacts/e2e-before-publication-review/` before current results were copied back, so prior runs
are not release evidence here. The full Linux Go run had 169 top-level passes and 862 nested
passes across the three modules; these two levels are reported separately, not added as unique
test functions.

The 7 native C# skips are 2 OPA tests, 4 Postgres tests (including evidence retention and
same-hash approval reuse) and 1 JetStream test. The 2 native Python skips require Postgres.
These are skips, not passes; full infrastructure results are reported separately.
Every corresponding optional infrastructure suite was subsequently executed successfully on
Linux. This does not claim Windows-native integration coverage where those variables were unset.
The Go counts include top-level Test/Fuzz functions and separately counted nested subtests/seeds.
Packages with no tests are not test passes. Optional Postgres store branches may not be created
at all when their environment variable is absent; those omissions are additional to the explicit
skip counters above. The gateway's explicit skips were its JetStream dedupe/revocation-event
tests; trust's were Postgres backfill and snapshot tests. No sustained fuzz campaign was run.

## Command ledger

Commands below were executed from the repository root unless a directory is specified.
PowerShell redirection sent combined output to the named logs. `PYTHON` was the absolute
`C:/Work/AgenticMandate/agentic-mandate/.venv/Scripts/python.exe`. For native Go commands,
`$env:GOWORK='off'` was set. No real service credentials were supplied.

```powershell
git status --short
git branch --show-current
git log -3 --oneline
go version
dotnet --version
python --version
docker info --format '{{.ServerVersion}}'
rdctl list-settings
rdctl start --application.start-in-background --no-modal-dialogs

# In services/gateway-go:
go test -race -count=1 -v ./internal/approval

# Root:
make test PYTHON=C:/Work/AgenticMandate/agentic-mandate/.venv/Scripts/python.exe
make lint PYTHON=C:/Work/AgenticMandate/agentic-mandate/.venv/Scripts/python.exe
make audit PYTHON=C:/Work/AgenticMandate/agentic-mandate/.venv/Scripts/python.exe
dotnet run --project services/bank-agent-cs/tests/Mandate.Bank.Tests -- ApprovalDisplayTests
dotnet run --no-restore --project services/bank-agent-cs/tests/Mandate.Bank.Tests -- DisplaySecurityTests
.venv/Scripts/python.exe tools/publication_mutations.py
.venv/Scripts/python.exe tools/publication_mutations.py
.venv/Scripts/python.exe -m pytest -q --junitxml=artifacts/publication-readiness/orchestrator.xml services/orchestrator-py/tests
opa fmt --fail policy
opa check --strict policy/payments.rego policy/payments_test.rego
opa test -v policy/payments.rego policy/payments_test.rego
opa test --coverage --threshold 95 policy/payments.rego policy/payments_test.rego
.venv/Scripts/python.exe contracts/tools/validate_delegation_vectors.py
.venv/Scripts/python.exe contracts/tools/validate_delegation_vectors.py --mutations
.venv/Scripts/python.exe -m unittest discover -s tools/mandate-verify -v
.venv/Scripts/python.exe contracts/tools/gen_merkle_vectors.py --check
.venv/Scripts/python.exe contracts/tools/delegation_diff.py
.venv/Scripts/python.exe -m ruff check tools/publication_mutations.py
.venv/Scripts/python.exe -m ruff check .
git diff --check
./tests/e2e/rancher.ps1 -Full
$env:GOTOOLCHAIN='go1.27.4'
make lint 'SHELL=C:/Progra~1/Git/bin/bash.exe' PYTHON=C:/Work/AgenticMandate/agentic-mandate/.venv/Scripts/python.exe
make audit 'SHELL=C:/Progra~1/Git/bin/bash.exe' PYTHON=C:/Work/AgenticMandate/agentic-mandate/.venv/Scripts/python.exe
```

The native `make lint` and `make audit` attempts hit Windows `cmd.exe` parsing of POSIX `for`
loops. Equivalent commands were run directly in PowerShell, retaining each failure:

```powershell
foreach ($module in @('libs/go','services/trust-go','services/gateway-go')) {
    Push-Location $module
    golangci-lint run --config C:/Work/AgenticMandate/agentic-mandate/.golangci.yml ./...
    Pop-Location
}
dotnet format --verify-no-changes services/bank-agent-cs/tests/Mandate.Bank.Tests/Mandate.Bank.Tests.csproj
dotnet format --verify-no-changes --no-restore services/bank-agent-cs/tests/Mandate.Bank.Tests/Mandate.Bank.Tests.csproj
foreach ($module in @('libs/go','services/trust-go','services/gateway-go')) {
    Push-Location $module
    govulncheck ./...
    Pop-Location
}
.venv/Scripts/python.exe -m pip_audit ./services/orchestrator-py
dotnet list services/bank-agent-cs/tests/Mandate.Bank.Tests package --vulnerable --include-transitive
```

Native lint also ran ruff over the repository and mypy in `services/orchestrator-py` before
the shell-loop failure. The mutation tool prints every inner `dotnet run` command and exit
code; subsequent runs use `--no-restore`, retaining the initial package restore.

The fresh Rancher launcher attempt did not complete (exit 1): PowerShell surfaced BuildKit's
`#1 [internal] load build definition from Dockerfile.runner` stderr diagnostic as
`NativeCommandError` under the script's Stop preference and redirected logging. No suites ran
in that attempt. After about eight minutes without test output and inspection of the process
and BuildKit worker state, its observed `buildctl` process was stopped with
`rdctl shell -- kill -TERM 636`. A cached-runtime fallback was prepared and executed:

```powershell
.venv/Scripts/python.exe artifacts/publication-readiness/prepare_cached_runner.py
rdctl shell -- sh /mnt/c/Work/AgenticMandate/agentic-mandate/artifacts/publication-readiness/cached-runner.sh --full
$env:GOTOOLCHAIN='go1.27.4'; go version
```

For each of `libs/go`, `services/trust-go` and `services/gateway-go`, with
`GOTOOLCHAIN=go1.27.4` and `GOWORK=off`, the patched verification commands were:

```powershell
go vet ./...
go test -race -count=1 -json ./...
govulncheck ./...
govulncheck -show verbose ./...
```

The initial patched audit identified module-only advisory GO-2026-6865 in
`github.com/klauspost/compress` v1.20.0 (no imported package/call reported). In both service
directories, `go get github.com/klauspost/compress@v1.20.2` was then executed. The verbose
audit was repeated for all three modules against the final manifests. The four updated
`go.mod`/`go.sum` files were copied into the isolated runner before its service suites started,
using `rdctl shell -- nerdctl --namespace mandate-e2e cp <absolute-source> mandate-e2e-runner:/review/<relative-path>`.
SHA-256 hashes of both runner module manifests were compared with `Get-FileHash` locally.

The copy commands were:

```powershell
rdctl shell -- nerdctl --namespace mandate-e2e cp /mnt/c/Work/AgenticMandate/agentic-mandate/services/gateway-go/go.mod mandate-e2e-runner:/review/services/gateway-go/go.mod
rdctl shell -- nerdctl --namespace mandate-e2e cp /mnt/c/Work/AgenticMandate/agentic-mandate/services/gateway-go/go.sum mandate-e2e-runner:/review/services/gateway-go/go.sum
rdctl shell -- nerdctl --namespace mandate-e2e cp /mnt/c/Work/AgenticMandate/agentic-mandate/services/trust-go/go.mod mandate-e2e-runner:/review/services/trust-go/go.mod
rdctl shell -- nerdctl --namespace mandate-e2e cp /mnt/c/Work/AgenticMandate/agentic-mandate/services/trust-go/go.sum mandate-e2e-runner:/review/services/trust-go/go.sum
rdctl shell -- nerdctl --namespace mandate-e2e exec mandate-e2e-runner sha256sum /review/services/gateway-go/go.mod /review/services/trust-go/go.mod
Get-FileHash services/gateway-go/go.mod,services/trust-go/go.mod
```

The fallback uses the existing runner image, mounts `source.tar` read-only, extracts current
tracked sources plus the new test/tool into `/review`, points `/work` there, sets `GOWORK=off`,
runs shared Go vet/race tests, then the repository's unchanged `tests/e2e/full.sh`. That script
runs real infrastructure suites, contracts, differential, evidence, journey and demo. It does
not substitute cached source binaries for the reviewed source. The snapshot preceded later
documentation, Dependabot and Dockerfile-pin edits; those do not change the tested application
source. The dependency manifests and expanded Unicode characterisation test were copied into
that source tree before their suites ran. This is distinct from successfully building the
updated runner Dockerfile. Test containers were cleaned up by the launcher; `rdctl shutdown`
then restored the initially stopped Rancher runtime.

Secret and privacy checks:

```powershell
go run github.com/zricethezav/gitleaks/v8@v8.24.3 detect --source . --redact --report-format json --report-path artifacts/publication-readiness/gitleaks-history.json
.venv/Scripts/python.exe artifacts/publication-readiness/inventory.py
go run github.com/zricethezav/gitleaks/v8@v8.24.3 dir --redact --report-format json --report-path artifacts/publication-readiness/gitleaks-tree.json artifacts/publication-readiness/scan-tree
go run github.com/zricethezav/gitleaks/v8@v8.24.3 dir --redact --report-format json --report-path artifacts/publication-readiness/gitleaks-tree-final.json artifacts/publication-readiness/scan-tree
git ls-files '*.pem' '*.key' '*.p12' '*.pfx' '*.crt' '*.env*'
pdftotext -layout docs/trust-layer/Agent-Trust-Layer-Report.pdf artifacts/publication-readiness/report-pdf.txt
pdfinfo docs/trust-layer/Agent-Trust-Layer-Report.pdf
.venv/Scripts/python.exe artifacts/publication-readiness/scan_pdf.py
.venv/Scripts/python.exe artifacts/publication-readiness/prepare_final_scan.py
go run github.com/zricethezav/gitleaks/v8@v8.24.3 dir --redact --report-format json --report-path artifacts/publication-readiness/gitleaks-release.json artifacts/publication-readiness/scan-tree-final
.venv/Scripts/python.exe artifacts/publication-readiness/classify_release.py
.venv/Scripts/python.exe artifacts/publication-readiness/summarize_results.py
rdctl shutdown
rdctl shell -- nerdctl --namespace mandate-e2e exec mandate-e2e-runner curl -I -L --max-time 20 https://proxy.golang.org/github.com/klauspost/compress/@v/v1.20.2.zip
rdctl shell -- nerdctl --namespace mandate-e2e cp /mnt/c/Work/AgenticMandate/agentic-mandate/services/bank-agent-cs/tests/Mandate.Bank.Tests/DisplaySecurityTests.cs mandate-e2e-runner:/review/services/bank-agent-cs/tests/Mandate.Bank.Tests/DisplaySecurityTests.cs
dotnet run --no-restore --project services/bank-agent-cs/tests/Mandate.Bank.Tests -- DisplaySecurityTests
```

The first directory scan raced snapshot extraction and scanned only 148 bytes. Its zero-findings
result is invalid as release evidence. The subsequent completed-snapshot scan is the relevant
one. The inventory script classifies each history finding against its exact historical source
line and the generator's two fixed subject UUIDs; it records file/domain/count metadata instead
of printing potential secret values. Repository discovery also used `rg`, `rg --files`,
`Get-Content`, `git diff` and tool/process checks to inspect the referenced implementation,
manifests, guidance and logs. No secret allowlist or security-check suppression was added.

## Secrets, personal data and dependency review

The history scan covered 26 reachable commits and about 2.89 MB, exiting 1 with 152
`generic-api-key` findings. All 152 were classified as the two deterministic `token_sub` fixture
UUIDs in `contracts/testdata/delegation-vectors.json`, defined by
`contracts/tools/gen_delegation_vectors.py`. They are not access tokens. The completed snapshot
scan covered about 3.36 MB and also reported 152 findings; classification is retained locally.
Do not call these raw scanner runs clean or suppress the whole fixture file.

The inventory covered 358 tracked files at the start of review. No tracked key/certificate/env
files matched the filename check and no PEM private-key markers were found in tracked UTF-8
text. Public test certificates are embedded in JSON, as permitted by repository rules. The
single tracked binary was the trust-layer PDF; extracted-text/metadata results are recorded
separately: 18,540 extracted characters, no email addresses, PEM private-key markers or local user
paths; metadata contained a title, browser/producer and timestamps, with no author field listed.
These scans do not prove the absence of arbitrary encoded secrets or data in images. The final
361-file source snapshot scan reported the same 152 findings (all classified, 0 unclassified).

Tracked email matches are principally fake/test domains and synthetic sender-domain test
examples. Some deliberately use biller domains and `gmail.com` to test sender rules; a domain
match is not evidence of a real account. Git history contains three unique author/committer
email identities, all under `github.com` or `users.noreply.github.com`. The maintainer's name is
public in the licence. Those identifiers, the public repository handle and synthetic-looking
phone/account fixtures still warrant owner review before publication; this is not a claim that
the repository contains no personal data. No local Windows user/work paths were found in the
tracked-text scan at that point. This report necessarily records the supplied workspace path
in its exact command ledger.

Manifest/source review found public Go modules (with local shared-module replaces), public
PyPI dependencies, NuGet packages and public container registries. The optional C# offline path
expects separately built upstream libraries in `vendor/build`; no employer/private package feed
or proprietary dependency was identified in the tracked manifests reviewed. This is not an
authorship attestation or a full transitive licence/SBOM audit. Generated deployment SBOMs,
licence compatibility, remote repository settings and dependency provenance remain separate
publication checks.
Production integrations still require access to WhatsApp, Google/Gmail, a configured LLM
provider and a bank's APIs under their separate access and service terms. Public SDKs and fake
test implementations do not make those hosted services open-source dependencies. No employer
or private dependency reference was identified in the reviewed manifests and documentation;
these scans cannot establish ownership of every historical line.
Python requirements use version ranges rather than a committed full resolution lock; an audit
describes the resolution it checked, not every future dependency resolution. No container OS
vulnerability scan or externally supplied offline-bundle audit was performed.

## Necessary release fixes versus design proposals

Necessary fixes implemented here are the missing boundary regression, reproducible mutation
evidence, explicit replay/display limitation tests, accurate documentation, update-monitoring
coverage, compress v1.20.2 and removal of the runner's Go 1.27.0 pin. The patched native
toolchain audit passed. A fresh runner/image build remains unverified; the Linux functional run
used the cached Go 1.27.0 runtime and must not be called a vulnerability-clean image build.

Architectural proposals are intentionally not implemented: expose a stable bank-issued payee
identifier in the human prompt; reject ambiguous registry displays; define a Unicode display
policy for format characters/confusables/normalisation; use grapheme-aware rendering; or fetch
registry-owned display data in the gateway. These require design decisions, wire/rollout review,
cross-language vectors and negative/mutation tests. Merely hashing additional hidden values
does not resolve an ambiguous human display. Blindly stripping all non-ASCII characters would
damage legitimate names and is not an agreed security policy.

Remaining security assumptions include trusted bank/gateway/registry/policy, unauthenticated
sender From headers below auto-approval limits, shared workload SVIDs rather than per-run proof
of possession, revocation latency, observe-mode non-enforcement, online file-held signing keys,
an audit monitor that must be deployed, Python's post-handshake peer check, user social
engineering and email content sent to an LLM provider. This review does not remove those risks.

## Follow-up after the adversarial review (2026-11-29)

An adversarial review of this state (branch `fix/review-followups`) found gaps that passing tests
had hidden. Fixed in that branch:

| Finding | Change | Evidence |
|---|---|---|
| The auto-pay sender check ignored the public suffix: `bescom.xyz`, `bescom.co.uk`, `notices.bescom.top` named the payee and skipped the prompt | Allowed-suffix list (ADR D34, `MANDATE_AUTOPAY_SENDER_SUFFIXES`) | 8 new orchestrator tests; restoring the any-suffix fallback fails 4 |
| No test linked the WhatsApp prompt to the signed display: a body or template parameter naming another payee passed every gateway package | Fake records body and parameters; `TestPromptShowsTheSignedDisplay` | Both mutations now killed |
| Removing the verifier's `decision` or `jti` check failed no test | `ApprovalVerifierRuleTests` (2 tests) | Both mutations now killed |
| The replay mutation only exercised the in-memory fake | `tools/publication_mutations.py` mutates the Postgres UNIQUE constraint and its mapping when `MANDATE_TEST_PG` is set | Run in the e2e runner image against Postgres 16: all four mutations killed, every restored baseline passed (`mutations-postgres.log`) |
| Docs overstated: "never decides", "last line of defence", sender "is the payee's own", T6 evidence | README, security.md T3, T5a, T6, T6a, T7 and residual risks corrected | |

The full container suite on the starting state (`cbbc079`) was re-run with a freshly built runner
image from the updated Dockerfile (`go version` in the image: go1.27.4 linux/amd64), which closes
the fresh-runner-build gate above: all 10 suites passed, bank 89/0/0 with real infrastructure.
The production service images were not rebuilt. The
remaining design proposals (show the mandate, sanitise the reference, escape WhatsApp markup, bind
sender domains in the registry) are listed in security.md and are not implemented.

## Unexecuted or unverifiable checks

The updated Dockerfile must be rebuilt and audited; a cached-runtime source test is not that
build. No live external bank, WhatsApp, Gmail, production deployment, mobile-client rendering,
long-running fuzz campaign, load test, independent penetration test, remote branch-protection
inspection or Medium draft review was performed. Integration/e2e completion and any additional
environment failures are stated in the executed-results table rather than assumed from test
source. Unit-test fuzz seeds do not establish a sustained fuzzing result.
The Windows `build.ps1 -Test` entrypoint and Kubernetes render were not run; their overlapping
test suites were exercised through the commands above, but this does not verify those build or
deployment entrypoints. No requested functional suite remains blocked after the fallback run.
