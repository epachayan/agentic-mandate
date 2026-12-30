# Testing

Publication verification on 2026-11-29 is recorded in
[publication-readiness.md](publication-readiness.md), including actual results, skips, commands
and mutation evidence. The descriptions below identify suite scope, not proof of execution.

Approval display regression coverage is shared by Go `TestSanitizeDisplayVectors` and C#
`ApprovalDisplayTests.Sanitising_matches_the_shared_vectors`: 17 vectors, including 59 ASCII
characters followed by a supplementary character and an ASCII suffix at a 60-code-point limit.
Go `TestPromptShowsTheSignedDisplay` checks that the prompt body and the approval template
parameters show the same sanitised display the assertion signs (mutation-checked for both).
`DisplaySecurityTests` characterises truncation/masking collisions, preserved Unicode format
characters and confusables, split graphemes, and single-use approvals with equal intent hashes.
Run `python tools/publication_mutations.py` to test an incorrect UTF-16 slice and a bypassed
in-memory approval-consumption refusal in disposable copies, with baseline/restoration checks.
With `MANDATE_TEST_PG` set it also mutates the production control: it drops the
`approval_jti` UNIQUE constraint, then the mapping of its violation to `approval_already_used`,
and requires `Postgres_end_to_end_with_service_and_settlement` to fail each time. Without the
variable it says so and does not claim the Postgres mutations.

Fakes exist only for systems we do not own (WhatsApp, Google, the LLM API, the bank, SMTP).
Everything we run in production (Postgres, NATS, OPA, Keycloak, SPIFFE mTLS) is real in the
integration and end-to-end tests.

| Layer | What | How to run | Needs |
|---|---|---|---|
| Policy | 41 Rego tests (14 for delegation, 10 for malformed input; each deny mutation-checked), ≥ 95 % coverage; the release bundle (ADR D36): same bytes on every machine, inventory covers all code and data, altered archives refused, 6 rules mutation-checked with the monitor image | `make policy` | `opa` |
| Gateway | unit + store contract on memory **and** Postgres, JetStream dedupe, SPIFFE mTLS authorisation, API-level flows; delegation: the shared verifier in `libs/go/delegation` (tested there on all golden vectors), every `mail:read` vector through `GET /v1/mail/messages`, each run route against each binding, observe vs enforce, revocation cache rules (each mutation-checked) and the JetStream consumer, config refusals (ADR D33: environment allow-list, verify-full Postgres, TLS NATS with creds, https endpoints parsed with a host, in production and staging, the migrate command, each mutation-checked; the checks themselves in `libs/go/prodconfig`); race detector | `make gateway` | `MANDATE_TEST_PG_DSN`, `MANDATE_TEST_NATS_URL` (optional) |
| Trust authority | Go verifier on all golden vectors plus a per-rule mutation test, CA profile, policy refusal table, store contract on memory **and** Postgres (hash chain, tamper, concurrency, Merkle nodes, backfill, revocation snapshot, first issuance counts a renewal), Merkle tree against independent vectors (RFC 6962 reference root, tamper, misfit proofs, rewritten history), revocation authority and signed list, API flows (idempotency, peer and scope restrictions, kill switch, audit proof after a renewal), config refusals (ADR D33: TRUST_ENV allow-list, verify-full Postgres, TLS NATS with creds, https OIDC URLs parsed with a host, staging as strict as production, the migrate command, each mutation-checked); Go fuzz targets (verifier, certificate shim, claims, header), property tests (narrowing against an oracle, revocation of any ancestor, every single-byte leaf change); race detector; writes Go-issued samples | `make trust` | `MANDATE_TEST_PG_DSN` (optional) |
| Bank agent | Unit, service and integration tests (12 for the decision record, ADR D36: the pinned policy and engine on a real OPA, shared canonical JSON vectors, the bytes sent are the bytes stored, only the accepting decision is saved on both stores through a dry run, a mandate change, races, a failed commit and a restart, the digest in interim and final receipts; 22 rules mutation-checked; 15 for payment outcomes, ADR D35, listed below; 2 for the approval assertion's `decision` and `jti` rules, each mutation-checked; 3 display and replay characterisation tests in `DisplaySecurityTests`; 6 for production start-up, ADR D33: one refusal per transport and settlement setting, unknown environments, the migration command, `/v1` only on the internal port; each mutation-checked; 7 for the approval display binding, ADR D30: shared sanitising vectors, matching and mismatched display, missing claim, Go-signed display; 26 for delegation, including dispute evidence, receipt claims and operator-only export: vectors, mutation, Go interop, gate modes, revocation cache, replay rule, production checks, real OPA vs mirror, enforce over HTTP); 47 domain, service, settlement and infrastructure tests, including immutable settlement snapshots, post-send parse failures, bounded unexpected errors, mandate re-check under lock, Postgres concurrency, VRP signing, in-process HTTP and Go-to-.NET approval interop | `make bank` | `MANDATE_TEST_PG`, `MANDATE_TEST_OPA_URL` (optional) |
| Orchestrator | Unit and integration tests (14 for the extraction claim, ADR D36: it changes no scope, ceiling, payee or intent, survives a restart with another model, is never set by model output, and is named unavailable when missing; 12 rules mutation-checked; replaced SVID files are loaded without a restart, `test_svid_reload.py`; the retired pool closes after its last in-flight call, `test_svid_pool_retirement.py`; 4 for unresolved payments and late messages, ADR D35; 41 for production config, ADR D33: https endpoints parsed with a host, verify-full Postgres, TLS NATS with creds in production and staging, dev and test unaffected, the migrate command, `_FILE` precedence; 82 for the model-output checks of ADR D31 and D34: amount printed as money through one shared parser (negative amounts, extra decimals, partial numbers, malformed grouping and foreign currency markers rejected alike by normalize_amount, amount_appears_in and currency_of), currency decided in code, sender domain only under an allowed public suffix (the payee's name under another suffix needs approval; mutation-checked), forwarded bill needs approval; 31 for delegation, including replies an enforcing gateway refuses and their counter: scope table, adversarial model output, header on every call, renewal, redelivery, restart, trust outage in enforce and observe); 54 earlier: golden vectors, deterministic guards, token service (refresh rotation, exchange, private_key_jwt), workflow scenarios incl. prompt injection, crash/retry, redelivery; Postgres durability across a full restart | `make orchestrator` | `MANDATE_TEST_PG_URL` (optional) |
| MCP server (ADR D39) | `services/mcp-py`: 96 tests against a fake Keycloak and bank agent and a real mTLS server: 13 bad tokens, the scope, token exchange instead of pass-through, another user's payment, only the allowed fields, "do not pay again" for every unfinished status and every outage, the protocol's header rules, `Origin`, 14 refused settings, replaced SVID files; `test_svid_pool_retirement.py` checks that the old pool closes after its last read. 44 rules removed in turn: 42 fail a test, and the other two are repeated by a second check. At the bank agent: 7 tests, 6 rules removed in turn, each caught | `make mcp`, `make bank` | Python; Postgres for one bank test |
| Contracts | 152 delegation golden vectors (some with their own trust bundle, for intermediate cases) through the Python reference verifier (coverage of R1 to R11, byte-identical regeneration, mutation table); every event the Go and C# tests emit validated against `contracts/events`; Go-issued certificates and the signed revocation list checked by the Python reference; hostile header sizes rejected quickly | `make contracts` | after gateway, trust and bank tests |
| Delegation differential | the golden vectors plus 692 deterministic mutations through the Python, Go and C# verifiers; any disagreement in verdict or rule fails | `make delegation-diff` | Go, .NET, Python |
| Evidence verifier | `tools/mandate-verify` on a valid bundle, an unresolved and an operator-resolved one (ADR D35), and one broken bundle per failure type (18 types, versions 1 to 4; the external bank's signed answer, ADR D40); decision record (ADR D36): every required member deleted, every value altered, 22 wrong records that the bank signed, and a downgrade to version 1 or 2, 14 rules mutation-checked; answers per dispute question (ADR D38): one bundle for each reachable verdict, every required claim deleted or mistyped, wrong keys, both output formats and their exit codes, malformed amount and audit timestamps return named failures and undetermined answers, and no corrupted member stops the report, 56 original rules mutation-checked plus review regressions for approval and malformed-input gates; a payment under a renewed run certificate (renew entry is the parent's issuance; a refused renewal is not); RFC 9162 inclusion and consistency verifiers on the independent Merkle vectors; the consistency command; Go-served audit proofs (versions 1 and 2) and a consistency proof verified in Python | `make mandate-verify` | `cryptography` |
| Audit log monitor (ADR D37) | `tools/audit-monitor`: honest growth, one test per way of tampering (rewritten entry, shorter log, other key, stale head, altered, deleted or rolled back stored head), the command line over mTLS; the image holds every module it imports; trust authority route and role rules; e2e: the log grows and is accepted, entries are refused. Each of 20 rules was removed in turn and a named test failed. The alert rules have promtool tests, including a retry that succeeds | `make audit-monitor`, `make alerts` | `cryptography`; Docker or promtool |
| Network policies | `tools/test_network_policies.py`: every connection between workloads that one side lets in is let out by the other, the trust authority has no path to the bank agent, and the MCP server reaches nothing else. Enforcement itself was tried by hand in a cluster (ADR D37) | `make policy` | PyYAML |
| Kubernetes overlays | `tools/test_k8s_overlays.py`: an overlay has the base's namespace and generates every ConfigMap that pods ask for | `make policy` | PyYAML |
| End to end | the whole user journey through all five real services over mTLS, with a second agent asking over MCP, delegation in `enforce` at the bank and the gateway, plus attack steps with a stolen orchestrator identity and the offline evidence check | `make e2e` |
| Rogue-agent demo | containment and dispute story on the e2e stack (docs/demo.md); exits non-zero if an expected refusal does not happen | `make demo` | Postgres, NATS, OPA, Keycloak (see `tests/e2e/run.sh`) |
| Hostile-custodian demo | 14 attacks by whoever holds the bank agent's database or receipt key, each with its stated result, on fake bundles (`test_hostile_custodian.py`) and on the demo's live bundle; exits non-zero if an attack is caught less, or goes further, than stated | `make mandate-verify`, `make demo` | the live part as above |

Cross-language contracts are enforced, not documented: the intent hash has one set of golden
vectors (`contracts/testdata/intent-vectors.json`) that all three implementations must reproduce,
and the bank agent's tests verify the approval assertion that the gateway's tests actually signed.

### Native Windows stand-ins

| Linux | Native Windows (Rancher Desktop) |
|---|---|
| `make e2e` | `rdctl shell -- sh /mnt/c/<repo>/tests/e2e/rancher.sh --e2e` (journey only) |
| integration suites | `rdctl shell -- sh /mnt/c/<repo>/tests/e2e/rancher.sh --full` (every suite with real infrastructure, then the journey) |
| `make k8s` | `kubectl kustomize --load-restrictor LoadRestrictionsNone deploy/k8s/overlays/production` (or install kustomize) |
| `python3` | `make PYTHON=C:/<repo>/.venv/Scripts/python.exe ...` (absolute path; recipes `cd`) |

From Git Bash prefix `MSYS_NO_PATHCONV=1`. Do not redirect `rancher.ps1` output in PowerShell
(`*>`, Tee-Object): stderr lines become terminating errors. The two orchestrator Postgres tests
need Linux (psycopg's async mode cannot use the Windows Proactor event loop); run them through
`rancher.sh --full`.

## End-to-end journey (`tests/e2e/journey.py`)

On Windows with Rancher Desktop running, run from the repository root:

```powershell
./tests/e2e/rancher.ps1
# All policy, gateway, bank, orchestrator and contract suites with integration tests enabled,
# followed by the end-to-end journey:
./tests/e2e/rancher.ps1 -Full
```

The launcher uses `rdctl shell` to reach Rancher's active Linux engine (Docker/Moby or containerd
through `nerdctl`), so it also works when the Windows Docker named pipe is unavailable.
Containerd tests use a dedicated `mandate-e2e` namespace. It builds a Linux test runner with Go, .NET and
Python, starts dedicated Postgres, NATS JetStream, OPA and Keycloak containers, then runs the
three real services over SPIFFE mTLS and drives the journey below. The first run downloads
images and dependencies. Logs are copied to `artifacts/e2e/`; test containers and their anonymous
volumes are removed on exit. Other containers are left running. The runner image stays cached.
The test uses development credentials and external API fakes; it sends no real payments or mail.
`-Full` provisions separate test databases and sets all `MANDATE_TEST_*` variables, enabling
the Postgres, JetStream and OPA integration tests. It saves per-suite logs under
`artifacts/e2e/logs/`, policy coverage, Python JUnit results and `artifacts/e2e/suites.tsv`.
Every suite is attempted even if an earlier suite fails; the command fails if any suite fails.

1. forged webhook signature → 401
2. unlinked number → link invite
3. Keycloak login (code + PKCE), verified phone must match → linked; callback single-use
4. Gmail connect (code + PKCE at the fake Google, verifier checked)
5. bill found; the injected "transfer ₹99,999" instruction in the email has no effect; approval prompt
6. Approve from another phone → ignored
7. Approve → bank receives one VRP payment; the fake bank verifies `private_key_jwt` and the detached JWS
8. WhatsApp and email confirmations; ES256 receipt verifies and binds the intent hash and approval
9. second tap and repeated request → still exactly one payment

## Agent Trust Layer: acceptance scenarios to tests

BRIEF section 9; every scenario has at least one automated test (status: all passing in the
full gate on the merged branch, tag `atl-complete`, 2026-11-20).

| # | Scenario | Tests (file) |
|---|---|---|
| 1 | Normal bill payment end to end with delegation in enforce | e2e journey steps 1 to 14 plus "every payment call carried a delegation" and "evidence bundle v4 ... verifies offline" (`tests/e2e/journey.py`, `tests/e2e/delegation_steps.py`); `test_approval_path_end_to_end` (`services/orchestrator-py/tests/test_workflow.py`); `Enforce_over_http_rejects_before_the_store` (`DelegationGateTests.cs`) |
| 2 | Payment sub-agent above the run ceiling: `ceiling_exceeds_parent` | `TestEveryRefusal` (`services/trust-go/internal/policy/policy_test.go`); `TestChildAcceptedExactlyWhenNarrowerOrEqual` (`internal/ca/narrowing_property_test.go`); vector `r8_ceiling_exceeds_parent`; e2e step "payment sub-agent above the run ceiling refused"; demo step (b) |
| 3 | Child scope its parent lacks: `scope_widening` | `TestEveryRefusal`; `TestChildAcceptedExactlyWhenNarrowerOrEqual`; vector `r8_scope_widening` |
| 4 | Payee or amount differs from the sub-agent certificate: hard deny | `test_payee_mismatch_delegation`, `test_amount_exceeds_delegation` (`policy/payments_test.rego`); vectors `r11_other_payee`, `r11_amount_above_ceiling`; `Real_policy_agrees_with_mirror_on_delegation` (`DelegationGateTests.cs`); e2e step "payee_mismatch_delegation"; demo step (b) |
| 5 | Revoking the run stops the payment sub-agent within the bound (orchestrator by run_id, or operator); the orchestrator is refused by sub, by workload, or for another workload's certificate | `TestRevokingARunRevokesItsPaymentCertificates`, `TestAuthority` (`services/trust-go/internal/revoke/revoke_test.go`); `TestRevocationAuthorityAndKillSwitch` (`internal/httpapi/httpapi_test.go`); `TestRevokingAnAncestorRevokesTheDescendant` (`revocation_property_test.go`); vector `r9_revoked_parent`; `TestRevokedRunCannotReadMail` (gateway); e2e steps "run revoked" and "revoked run at the gateway"; demo step (c) |
| 6 | Wrong mTLS peer rejected | vector `r10_wrong_peer` (all three verifiers); `TestEachRunRouteChecksItsScopeAndBindings` (gateway, "another peer", "no mTLS peer") |
| 7 | `sub` differs from the token `sub`: rejected | vector `r10_wrong_sub`; `TestEachRunRouteChecksItsScopeAndBindings` ("another sub"); `Subject_must_match_token` (`ServiceTests.cs`) |
| 8 | Expired delegation rejected; a long approval wait renews and succeeds | vector `r3_expired_leaf`; `Expired_replay_still_needs_every_other_rule` (`ExpiredReplayTests.cs`); `test_long_approval_wait_renews_and_reissues_the_payment_certificate` (`test_delegation.py`); `TestRenew` (trust httpapi); e2e step "expired delegation rejected ... renewal plus a new payment sub-agent accepted" |
| 9 | Revocation list unavailable beyond the bound: fail closed | vectors `r9_stale_list`, `cx1_list_from_future`; `Revocation_list_and_events` (`DelegationGateTests.cs`); `TestEachRunRouteChecksItsScopeAndBindings` ("stale list"); `TestNotModifiedNeverRefreshesFreshness` (gateway revocation cache) |
| 10 | Golden vectors pass everywhere; breaking a rule fails them | `TestGoldenVectors`, `TestMutationEachRuleCaught` (`libs/go/delegation/vectors_test.go`, shared by the trust authority and the gateway); `Golden_vectors_pass`, `Every_rule_is_caught_by_a_vector` (`DelegationTests.cs`); `validate_delegation_vectors.py --mutations`; `delegation_diff.py` (844 cases, three implementations) |

## Owner additions of 2026-11-21 to tests

| Feature | Tests (file) |
|---|---|
| Merkle audit log (CX-5, ADR D26) | `TestMerkleRootsMatchIndependentVectors`, `TestMerkleInclusionProofs`, `TestMerkleConsistencyProofs`, `TestConsistencyFailsWhenHistoryIsRewritten`, `TestMerkleVerifiersRejectMisfitProofs` (`internal/audit/merkle_test.go`, vectors from `contracts/tools/gen_merkle_vectors.py`); `TestAuditMerkleContract`, `TestMerkleBackfillOfOlderRows` (`internal/store/merkle_contract_test.go`); `TestSignedTreeHeadsAreConsistent`, `TestAuditProofUntilEndsAtAcceptance` (`internal/httpapi/audit_merkle_test.go`); `test_merkle_v2.py` (verifiers, evidence version 2, consistency command, Go interop) |
| Intermediate KeyUsage and agent subject (R2, D23 addendum) | vectors `cx5_intermediate_*`, `cx5_agent_*` and `cx2_name_other_type_kept` in all three verifiers and `delegation_diff.py` |
| Revocation list read from one snapshot | `TestRevokedReadsOneSnapshot` (`internal/store/revoked_snapshot_test.go`) |
| Operator-only evidence export (ADR D27) | `Only_an_operator_peer_and_client_with_evidence_read_may_export`, `Over_http_the_agent_is_refused_and_the_operator_cannot_act_as_an_agent` (`EvidenceAccessTests.cs`); e2e step "the orchestrator cannot export evidence" |
| Refused replies counted (D24 addendum) | `test_reply_refused_metric.py` |

Each new check was removed in turn and a named test failed (mutation check).

## Payment outcomes (ADR D35) to tests

`LossyBank` takes the money, can lose any reply, and forgets an idempotency key after 24 hours, so a
late resubmission shows up as a second payment.

| Rule | Test (`PaymentOutcomeTests.cs` unless named) |
|---|---|
| Lost replies never yield `failed`; the spend stays reserved | `A_bank_that_loses_every_reply_never_yields_failed` |
| A later outage does not fail an earlier send | `A_bank_outage_after_lost_replies_is_not_a_failure` |
| The send is recorded before it happens | `A_crash_after_sending_is_remembered` |
| Internal errors after a send are unresolved | `Repeated_internal_errors_after_a_send_are_unresolved` |
| A 4xx on a resubmission or a status query is no outcome; 408, 503 and other odd answers to a send are unknown | `A_refused_resubmission_does_not_reject_the_earlier_attempt`, `Only_the_payments_own_status_rejects_it`, `Error_mapping` (`InteropTests.cs`) |
| Nothing is sent after 23 h, not even after a slow token request; the window only shrinks | `Nothing_is_sent_after_the_resubmission_window`, `Every_send_carries_the_deadline_of_the_first`, `A_slow_token_does_not_carry_a_send_past_its_deadline` (`InteropTests.cs`) |
| A refusal of one worker's request does not erase another worker's send | `A_late_refusal_does_not_erase_another_workers_send` |
| A worker that lost its lease does not send | `A_worker_that_lost_its_lease_does_not_send` |
| Unanswered polls surface, and polling can still settle | `Unanswered_status_polls_become_unresolved_and_polling_can_settle_it` |
| A payment that never left can still fail | `A_payment_that_never_left_can_still_fail` |
| Reconciliation: once, by an operator, with a reference, `not_found` only when proven | `Operator_records_settled_or_rejected_once`, `Not_found_needs_the_window_to_have_passed`, `Reconciliation_refuses_open_payments_and_bad_input`, `Over_http_the_agent_is_refused_and_the_operator_cannot_act_as_an_agent` (`EvidenceAccessTests.cs`) |
| Postgres: constraints, round trip, one answer wins, migration backfill | `Postgres_keeps_an_unresolved_payment_until_the_bank_answers`, `Postgres_migration_treats_claimed_payments_as_possibly_sent` (`IntegrationTests.cs`) |
| The user is told "not known", then the bank's answer | `test_unresolved_payment_is_reported_as_unknown_then_as_the_bank_answers` (`test_workflow.py`) |
| Late messages carry a new notify-only certificate | `test_late_messages_get_a_new_notify_only_certificate`, `test_late_message_survives_a_trust_outage_without_a_new_certificate` (`test_delegation.py`) |
| The external bank's signed answer: signature, pinned keys, right payment and terms (references, consent, amount, currency, payee account) after a send and on a poll, stored whole, compared with the receipt (ADR D40); a legacy poll without a saved account does not trust today's registry | `BankResponseTests` (8 tests, one on Postgres), including `A_poll_expects_the_payment_as_it_was_accepted`; `test_bank_response.py`; every rule removed in turn fails a test |
| mandate-verify never reports an unresolved payment as an outcome | `test_unresolved_is_not_reported_as_an_outcome`, `test_operator_resolution_is_named_and_complete` |

24 mutations (each rule above removed in a disposable copy, 2026-12-29) each made a named test fail.
The operator's success path over mTLS is covered at the service level, not by the e2e journey.

## Tests added by the structural refactor (branch refactor/structure)

The refactor changes no behaviour; every earlier test passes unchanged apart from renamed symbols.
New seams get their own unit tests:

| Seam | Tests (file) |
|---|---|
| Trust issuance use cases | `TestAdmitRefusesBlockedCallers`, `TestAdmitFailsClosedWhenTheBlockCheckFails`, `TestAdmitAppliesThePerUserRateLimit`, `TestPlanIssueRefusesMalformedRequests`, `TestRunCertificateSANAndResponse`, `TestPaymentCertificatesNumberTheirSANs`, `TestPaymentCapRefusesTheThousandthCertificate`, `TestPaymentAllocationErrorIsAnError`, `TestVerifyParentRefusals`, `TestPlanRenewalRefusals`, `TestRenewalAppliesTodaysPolicy`, `TestIssueMapsCommitTimeStoreErrors`, `TestIssueAuditsTheCertificate` (`services/trust-go/internal/issuance/issuance_test.go`) |
| Trust rate limiter | `TestBurstThenRefill`, `TestKeysAreIndependent`, `TestDefaultsAndMinimumBurst`, `TestIdleBucketsAreDropped`, `TestConcurrentUseRespectsTheLimit` (`internal/ratelimit/ratelimit_test.go`) |
| Refusal constructors | `TestRefusalConstructors` (`internal/policy/refusal_test.go`) |
| Shared Go module | `libs/go/problem`, `libs/go/revocationlist` tests; `libs/go/prodconfig` (ADR D33: environment, sslmode parsing, NATS, https with a host, the migration check) |
| Gateway notification delivery | `TestDeliverOnce` (`services/gateway-go/internal/httpapi/deliver_once_test.go`) |
| Bank evidence export | `EvidenceServiceTests` (ready bundle and its serial query, one serial without a parent, not found, no delegation, no trust authority, failed or v1 proof, the HTTP client query and failure mapping) |

