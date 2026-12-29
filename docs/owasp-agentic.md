# OWASP agentic risk mapping

This is Mandate's self-assessment against the **OWASP Top 10 For Agentic Applications 2026**,
Version 2026, dated December 2025 on its cover. Sources read on 2026-12-29: the
[official project home](https://genai.owasp.org/),
[2026 list](https://genai.owasp.org/top-10-for-agentic-applications-2026/) and its
[downloadable guide](https://genai.owasp.org/wp-content/uploads/2026/11/OWASP-Top-10-for-Agentic-Applications-2026-12.6-1-1.pdf).
The ten identifiers and titles below reproduce the guide's section headings and the official
2026 list. The URL's upload date does not change the December 2025 cover date. OWASP GenAI
Security Project publishes the guide under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); the Mandate analysis is original
and this mapping page is shared under that license.

Repository baseline: `4080d92` (`work/mandate-tasks`), including D30 to D34. D35 and task 2 are
pending integration and receive no control credit here. References T1 to T27 mean the threat
table in [security.md](security.md); D numbers mean [decisions.md](decisions.md). Test bodies,
not only names, were inspected. Tests were not executed for this documentation change.

`covered` would mean the named test fails if the stated control is removed and there is no
identified gap for the risk in Mandate's applicable surface. `partly covered` identifies the
tested behavior and an outstanding gap. `not covered` means no relevant tested control was
established. No whole risk is marked covered: the tests establish particular boundaries, not
complete resistance to every attack in a category.

| Risk | How it applies to Mandate | Control (ADR or threat) | Proving test (name and file; inspected assertions) | Status |
|---|---|---|---|---|
| ASI01: Agent Goal Hijack | A bill email can instruct the model to change amount or creditor, or select a different workflow intent. | D1, D2, D15, D31, D34; T3, T4, T18. [Fixed graph and deterministic checks](../services/orchestrator-py/src/mandate_orchestrator/graph/rules.py) constrain model output; the registry supplies creditors and policy gates payment. | `test_hallucinated_or_injected_amount_is_discarded` in [test_workflow.py](../services/orchestrator-py/tests/test_workflow.py): an injected account never enters state, a printed injected amount requires approval, and an invented amount yields `no_bill`. `test_adversarial_understanding_cannot_widen_the_run_certificate` in [test_delegation.py](../services/orchestrator-py/tests/test_delegation.py): injected scope strings cannot change the issued scopes or configured ceiling. | partly covered: extraction and scope boundaries are tested; a malicious printed amount below the auto-approve threshold can still pass the unauthenticated sender heuristic. |
| ASI02: Tool Misuse and Exploitation | Mail search, approval creation, payment submission and notifications are legitimate tools that can be misapplied within an agent's authority. | D3 to D6, D24; T5, T16, T24. A fixed graph chooses calls; gateway routes require run scopes; [PaymentService](../services/bank-agent-cs/src/Mandate.Bank.Application/PaymentService.cs) and [policy](../policy/payments.rego) constrain payment arguments. | `Hard_denials_cannot_be_approved_away` in [ServiceTests.cs](../services/bank-agent-cs/tests/Mandate.Bank.Tests/ServiceTests.cs): even an approval cannot permit an unregistered or suspended payee or an over-limit amount (using the Rego mirror). `TestConnectSearchAndRead` in [mail_test.go](../services/gateway-go/internal/mail/mail_test.go): a query containing CR/LF is rejected, and forged/reused connection state is refused. | partly covered: payment and mail argument boundaries are tested; no cited test establishes a general rate or cost budget against repeated otherwise-authorized tool calls. |
| ASI03: Identity and Privilege Abuse | A copied delegation or compromised orchestrator can be used for another subject, peer or scope. | D5, D15 to D19, D24; T18 to T20, T24. Delegation is bound to mTLS peer, token subject, scope and a fresh revocation list. | `TestEachRunRouteChecksItsScopeAndBindings` in [delegation_test.go](../services/gateway-go/internal/httpapi/delegation_test.go): each gateway run route refuses missing delegation, wrong peer/sub, payment certificate, revoked serial and stale list in enforce mode; observe mode is explicitly permissive. | partly covered: route bindings are tested; all orchestrator runs share an SVID, so a pod holding that identity can present another copied live run certificate (D19). |
| ASI04: Agentic Supply Chain Vulnerabilities | The workflow depends on LangGraph, model SDKs, service images, policy and deployment configuration even though it loads no dynamic tool marketplace. | [CI](../.github/workflows/ci.yml) audits dependencies, scans secrets and emits signed image provenance/SBOMs; these are adjacent supply-chain measures, not a tested admission guarantee. D3's service boundaries limit some compromise effects (T21). | None established for rejection of a poisoned agent dependency, model artifact, policy update or unsigned deployed image. CI configuration was inspected; a signing step is not a proving negative test. | not covered: no cited test verifies artifact admission or detects a malicious replacement of an agent dependency. |
| ASI05: Unexpected Code Execution (RCE) | Untrusted email and structured model output reach application parsers and SDKs. A future code-execution tool would expand this surface substantially. | D1 removes model-selected execution: [llm.py](../services/orchestrator-py/src/mandate_orchestrator/llm.py) returns two typed extraction schemas and the graph calls fixed service clients. It provides no shell or generated-code executor. | None established for an RCE boundary or sandbox escape. Extraction schema and amount tests do not prove that application dependencies cannot execute malicious input. | not covered: the exposed design avoids a code-execution tool, but no dedicated RCE control test was found. |
| ASI06: Memory & Context Poisoning | Email content and extracted fields enter per-run state; LangGraph persists state for later approval and settlement resumptions. | D1, D8 bound the workflow; [RunState](../services/orchestrator-py/src/mandate_orchestrator/graph/state.py) is per-run state and [llm.py](../services/orchestrator-py/src/mandate_orchestrator/llm.py) sends one email per extraction, with no RAG or general learned-memory store. These reduce exposure without establishing checkpoint integrity. | None established for detecting poisoned persisted graph state or preventing malicious context from affecting a later run. Crash/restart tests establish durability, not poisoning resistance. | not covered: no tested integrity or provenance control for persisted model context was established; absence of a vector store does not remove stored-context risk. |
| ASI07: Insecure Inter-Agent Communication | Services exchange delegated HTTP calls and asynchronous approval/payment events. Spoofed identities or a broker writer could misdirect the graph. | D5, D9, D19, D24, D33; T12, T19, T24, T27. SPIFFE mTLS, token checks and delegation bindings protect service calls; production refuses insecure transport. | `TestMTLSAuthorizesOnlyAllowedSPIFFEIDs` in [spiffetls_test.go](../libs/go/spiffetls/spiffetls_test.go): allowed orchestrator connects, but bank peer, missing certificate and foreign CA fail. `test_redelivery_and_stray_events_are_harmless` in [test_workflow.py](../services/orchestrator-py/tests/test_workflow.py): duplicate event, wrong approval id and unknown run do not submit a payment. | partly covered: peer authorization and event correlation are tested; these tests do not establish authenticated producer provenance for every broker event (the [dispatcher](../services/orchestrator-py/src/mandate_orchestrator/events/dispatch.py) correlates event data). |
| ASI08: Cascading Failures | Policy outages, bad extraction, duplicate delivery and lost bank replies can propagate into payment or notification mistakes. | D6 to D8, D31, D32; T4, T5, T13, T13a. OPA errors deny payment and the graph reuses a stable payment key when retrying. | `Fails_closed_when_opa_is_down` in [IntegrationTests.cs](../services/bank-agent-cs/tests/Mandate.Bank.Tests/IntegrationTests.cs): an unreachable OPA yields hard denial with `policy_unavailable`. `test_transient_failure_resumes_without_double_submit` in [test_workflow.py](../services/orchestrator-py/tests/test_workflow.py): after three fake submit failures, redelivery uses one key and creates one fake payment. | partly covered: policy outage and workflow retry boundaries are tested; exhausted unknown-outcome retries and retries beyond the bank's idempotency window are known D35 gaps at this baseline. |
| ASI09: Human-Agent Trust Exploitation | The user may approve misleading payee text or trust an unsupported payment outcome; an approval does not establish understanding. | D4, D25 to D27, D30; T2, T5a, T5b, T25. Gateway-signed display data is checked against the bank registry, and evidence links approvals to receipts. | `Approval_showing_another_payee_does_not_unlock` in [ApprovalDisplayTests.cs](../services/bank-agent-cs/tests/Mandate.Bank.Tests/ApprovalDisplayTests.cs): mismatching name or masked account yields `ApprovalRequired`, and the first refusal commits no outbox event. | partly covered: different signed display strings are refused; truncation/masking collisions, Unicode confusables, social engineering and the user's understanding remain unproved (T5b). |
| ASI10: Rogue Agents | A compromised or misaligned orchestrator can keep invoking tools, use fresh credentials after revocation or try payments within its existing limits. | D3, D6, D17, D18, D24; T5, T17, T21, T23, T24. The bank independently applies registry/policy controls and the trust authority blocks new issuance for a revoked principal. | `TestKillSwitchBlocksFutureIssuanceByDefault` in [httpapi_test.go](../services/trust-go/internal/httpapi/httpapi_test.go): revoking a user revokes its existing serial and subsequent issuance returns `principal_blocked`; another user can still obtain a run. `TestRevokedRunCannotReadMail` in [delegation_test.go](../services/gateway-go/internal/httpapi/delegation_test.go): after list revocation the same run cannot use gateway run routes. | partly covered: kill-switch issuance and gateway use are tested; revocation has a bounded delay and these controls do not contain arbitrary execution inside the trusted bank agent. |

## Limits

This is a self-assessment, not a compliance claim or an OWASP endorsement. The row statuses
describe evidence available in this repository, not certification of a deployment or complete
coverage of an OWASP category. Test citations describe inspected assertions; they are not a claim
that those tests were run for this change or that each cited control was newly mutation-tested.

The [residual risks](security.md#residual-risks-and-assumptions) are part of the assessment:

- D19 binds to a shared orchestrator SVID, with no per-run proof of possession. A stolen live run
  certificate remains usable by a holder of that service identity until expiry or revocation.
- D31 and D34 do not authenticate the From header or bind sender domains to registry payees.
  A spoofed sender, an unused allowed-suffix domain, or a common-word alias can still skip the
  prompt for a known payee and small payment. A compromised orchestrator need not apply the
  extra sender-based approval rule; the bank's limits still apply.
- The bank agent, its registry and policy, the gateway approval signer and relevant identity
  services are trusted. The bank holds payment credentials; arbitrary code execution there is
  not contained by its own checks. Separation from the trust authority does not remove this.
- Revocation can take up to the 30 s list-staleness bound. Observe mode does not enforce
  delegations. Python checks the SPIFFE peer after the TLS handshake, so a request may already
  reach an unexpected valid peer in the trust domain.
- Display signatures bind prompt data, not client rendering, visual identity or comprehension.
  Receipts attest the bank agent's statement, not independent bank-ledger evidence. Policy/input
  hashes and extraction model/prompt versions are not yet bound into the evidence bundle.
- Availability, dependency integrity, broker authorization and operator procedures depend on
  deployment. CI configuration and documented operational intentions alone are not proving tests.

## To recheck

- After D35 merges: ASI08 for send-before-send recording, lease fencing, the retry deadline and
  held reservations; ASI09 for truthful interim/final receipts and user messages; ASI07 for late,
  duplicate and reordered outcome events and late-message credentials; ASI10 for operator-only
  reconciliation and whether an operator answer can falsely close an ambiguous payment. Cite
  the merged negative and mutation tests before changing a status. D35 does not fix the sender
  heuristic, shared SVID or same-bill request under a fresh run.
- After task 2 merges: ASI01 and ASI08 for reconstructing the accepted policy decision; ASI09 and
  ASI10 for signed provenance and missing/altered decision evidence. Recheck ASI04 only if tests
  bind an OPA decision to an identified policy artifact, and ASI06 only if persistent context
  integrity actually changes. Model/prompt metadata must remain a labelled orchestrator claim;
  recording it does not make extraction trustworthy or let it influence authority.
