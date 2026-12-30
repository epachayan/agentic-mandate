# Threat model

Scope: the five services, their stores and the paths between them. Method: for each asset, who
could attack it and which control stops them. "Tested" names the test that would fail if the
control were removed.

The table is a test map. Actual publication-review executions, skips and limitations are in
[publication-readiness.md](publication-readiness.md); a named test here is not a claim it ran in
every environment.

## Assets

1. The user's money (via the VRP mandate).
2. The user's mailbox (Gmail read access).
3. The user's identity link (WhatsApp number ↔ realm account).
4. Signing keys: approval (gateway), receipt and Open Banking seal (bank-agent).
5. Agent authority: the trust authority's intermediate CA key and JWS key, and every agent
   certificate it issues (contracts/delegation.md).

## Threats and controls

| # | Threat | Control | Tested |
|---|---|---|---|
| T1 | Forged WhatsApp webhook triggers actions | HMAC-SHA256 over the raw body, constant-time compare; 401 otherwise | `TestUnsignedWebhookRejected`, e2e step 1 |
| T2 | Someone else presses a forwarded Approve button | approval bound to the `wa_id` from the user's verified `phone_number` claim at creation; reply from any other number is ignored and counted | `TestReplyFromAnotherNumberIsIgnored`, e2e step 6 |
| T3 | Prompt injection in an email ("pay X to account Y") | the LLM only extracts fields; control flow is a fixed graph; payees come only from the bank registry; the amount must be printed in the email as money; policy sits between extraction and payment, and a human approval does too unless the payment is small, to a payee paid before, and the email's sender domain ends in an allowed public suffix with the payee's name registered directly under it (ADR D31, D34). The payee's name under any other suffix (`bescom.xyz`) asks. The From header is not authenticated, and anyone can register the payee's name under an allowed suffix the payee does not use, or a common-word alias (`electricity.in`); such a sender below the auto-approve limit to a known payee can still be paid without a prompt. The money can only reach a registered payee, within the mandate's limits | `test_hallucinated_or_injected_amount_is_discarded`, `test_forwarded_small_bill_needs_approval`, `test_sender_must_be_the_payees_domain`, `test_payee_name_under_another_suffix_needs_approval`, `test_sender_suffixes_are_configuration`, e2e step 5 |
| T4 | Model hallucinates an amount or currency | `amount_appears_in`: the amount must sit next to a rupee mark in the email, so a date, year or account number does not count; `currency_of`: the currency is read in code from the amount text and never defaulted, and a disagreeing model currency drops the bill (ADR D31) | `test_amount_must_be_printed_as_money`, `test_bill_currency_is_decided_in_code`, `test_a_date_in_the_email_is_not_an_amount` |
| T5 | Compromised orchestrator pays an attacker | bank agent pays only registered payees (hard deny, not approvable); it snapshots the creditor at acceptance and never rebuilds an uncertain retry from mutable registry data; above-threshold payments need a gateway-signed approval bound to the intent hash; mandate rules are re-checked under lock; limits are enforced by the bank agent and by the bank | `Hard_denials_cannot_be_approved_away`, `Approval_for_another_intent_does_not_unlock`, `Registry_edit_after_accept_does_not_change_creditor`, `Postgres_mandate_change_between_evaluation_and_commit_is_not_accepted` |
| T5a | Compromised orchestrator shows the user one payee and pays another registered payee (the prompt text comes from the orchestrator, the intent hash binds only the payee id) | the gateway signs the payee text it showed in the assertion's `display` claim; the bank, which holds the registry, accepts the approval only if that text equals its own payee's sanitised name and masked account (ADR D30) | `Approval_showing_another_payee_does_not_unlock`, `Approval_without_display_does_not_unlock`, `Jwt_verifier_requires_and_returns_the_display_claim`, `TestAssertionSignsTheShownDisplay`, `TestPromptShowsTheSignedDisplay` (free-form body and template parameters carry the signed text), shared `approval-display-vectors.json`. The template wording itself is registered with Meta, outside this repository; only its parameter order (`whatsapp.Templates`) is pinned here |
| T6 | Replay of an approval for a second payment | assertion `jti` is a unique column on payments (`payments_approval_jti_key`), mapped to `approval_already_used` | `Postgres_end_to_end_with_service_and_settlement` (the production control; `tools/publication_mutations.py` drops the constraint and the mapping in turn when `MANDATE_TEST_PG` is set); `One_approval_pays_once` (service logic against the in-memory store, which mirrors the constraint) |
| T5b | Two registry payees have indistinguishable approval displays; Unicode text misleads the reader | Exact comparison binds the sanitised strings only. Truncation, control replacement and masked account suffixes can collide; confusables, format characters and split graphemes remain possible. No uniqueness or visual-safety control is implemented | `DisplaySecurityTests.Distinct_registry_payees_can_have_the_same_truncated_display`, `Confusables_invisibles_and_combining_sequences_are_not_normalised`; publication report |
| T6a | Identical intent hashes mistaken for replay protection | Approval consumption is independent of hash equality: a new request key with a consumed `jti` is denied; the same request key returns the existing payment; a fresh approval may authorise the identical intent | `Postgres_end_to_end_with_service_and_settlement` (production store, mutation-checked as in T6); `DisplaySecurityTests.Approval_consumption_is_independent_of_equal_intent_hashes` and `One_approval_pays_once` (against the in-memory store) |
| T7 | Token confusion (a receipt or other JWS presented as an approval) | distinct `typ` per artefact, validated; separate keys; a gateway-signed assertion counts only with `decision` "approved" and a `jti` | `Assertion_of_wrong_type_is_rejected`, `A_signed_decision_other_than_approved_is_not_an_approval`, `An_assertion_without_a_jti_cannot_be_consumed_and_is_refused` |
| T8 | Over-privileged tokens | every call uses a token exchanged down to one audience and one scope; resource servers check `aud`, `scope`, `azp` | `test_approval_path_end_to_end` (scope set), auth tests |
| T9 | `alg=none` / HS256 key confusion | algorithm allow-lists in all three validators | `TestRejectsAlgNoneAndHS256` |
| T10 | Account-link hijack (forwarded link) | HMAC ticket bound to the invited `wa_id`, 10 min TTL; ID token's verified `phone_number` must equal it; PKCE + state + nonce; session single-use | `test_unlinked_number_gets_bound_link_ticket`, e2e step 2 |
| T11 | Stolen refresh tokens from a DB dump | AES-256-GCM with the subject as AAD, keys from KMS-backed secrets, rotation by key id; Google tokens never leave the gateway | `TestKeyringRoundTripAndOwnerBinding`, `test_vault_binds_owner_and_rotates` |
| T12 | Lateral movement inside the cluster | SPIFFE mTLS with per-listener allow-lists, NetworkPolicy default deny, restricted pod security | `TestMTLSAuthorizesOnlyAllowedSPIFFEIDs` |
| T13 | Policy engine down → payments allowed | fail closed: any OPA error is a hard deny | `Fails_closed_when_opa_is_down` |
| T13b | An old or extra OPA policy/data bundle is reported as the payment's authority | one build-checked immutable `mandate` bundle contains Rego and data; the bank pins its inventory hash and OPA 1.10.1, checks same-response provenance, and refuses missing, extra or mismatched bundles before acceptance | `Policy_provenance_must_match_the_activated_bundle` (real OPA), `Pinned_response_keeps_exact_sent_input_and_bad_provenance_fails_closed`, `Submit_refuses_an_allow_without_trace_before_reservation`, `test_policy_inventory_covers_code_and_data` |
| T13a | Policy input missing a field, so a deny rule silently does not fire (a Rego comparison against an absent field is undefined) | every field the rules read must be present with the right type, else the hard denial `malformed_input`; `mandate.valid_to` is the only optional field | `test_each_missing_field_is_malformed`, `test_each_mistyped_field_is_malformed`, `test_empty_mandate_is_denied` (`policy/payments_test.rego`) |
| T14 | Notifications redirected to an attacker | recipients come from verified token claims; request bodies reject unknown fields | `TestNotificationsGoToTokenAddressesOnce` |
| T15 | Link invite used for phishing | invites only to URLs under the configured link base | `TestLinkInviteOnlyToConfiguredBase` |
| T16 | Gmail search used to exfiltrate | read-only scope, query character allow-list, 20 results max, body capped at 64 KiB, only to the token's own subject | `TestConnectSearchAndRead` |
| T17 | Stolen or runaway run credential keeps acting | per-run and per-payment certificates with short TTLs (30 min / 10 min); revocation by serial or run_id, subtree included; the bank and the gateway check the signed list (refresh 10 s, events at once) | `TestRevocationAuthorityAndKillSwitch`, `Revocation_list_and_events`, vector `r9_revoked_parent`, e2e step "run revoked", `TestRevokedRunCannotReadMail`, e2e step "revoked run at the gateway" |
| T18 | Compromised orchestrator widens its own authority (more scopes, higher ceiling, other payee) | scopes from a fixed table in code (D15); the trust authority enforces allow-lists, caps and narrowing (`scope_widening`, `ceiling_exceeds_parent`, ...); the bank re-verifies narrowing (R8) and policy hard-denies payee, currency and amount mismatches | `TestEveryRefusal`, `TestRequestCannotRaiseConfiguredCaps`, `test_no_model_output_can_add_a_scope`, `test_payee_mismatch_delegation`, e2e steps "ceiling_exceeds_parent" and "payee_mismatch_delegation" |
| T19 | Delegation replayed by another workload or for another user | the `workload` claim must equal the mTLS peer and `sub` the token subject (R10); certificates carry the SVID key they were issued to; an expired delegation reaches an idempotent payment replay only after every other rule (signature, lineage, revocation, binding) passed (CXR-03) | vectors `r10_wrong_peer`, `r10_wrong_sub`, `Enforce_over_http_rejects_before_the_store`, `TestIssueRunAndPaymentEndToEnd`, `Expired_replay_still_needs_every_other_rule` |
| T20 | Revocation list stale or withheld, so a revoked delegation keeps working | verifiers fail closed when the newest signed list is older than 30 s; lists are signed, numbered and never replaced by an older one; a 304 never extends freshness; a list stamped more than 30 s in the future or with another iss is refused, a list with the same number can only add serials, events never lower a watermark and are read from JetStream so a disconnect loses none (CXR-04, CXR-05, CXR-14, CXR-20); malformed list or key data never stops the refresh worker (CXR-10) | vector `r9_stale_list`, `Revocation_list_and_events` (no list, forged list, older number), vectors `cx1_list_from_future`, `cx1_list_future_past_leeway`, `RevocationCacheTests`, `RevocationEventsTests` |
| T21 | Trust authority compromise | it can mint delegations within its own caps and its allow-list, but cannot pay or approve: it holds no approval, receipt or Open Banking key and has no network path to the bank; payments still need a registered payee, policy and (above threshold) a gateway-signed approval; every issue is in a hash-chained audit log | NetworkPolicy `trust-authority` (no egress to the bank), `Hard_denials_cannot_be_approved_away`, `TestStoreContract` (tamper) |
| T22 | Audit log tampering to hide an issued delegation | append-only table with prev_hash/entry_hash chain under a transaction lock; signed checkpoints of the head, each also a signed tree head over an RFC 6962 Merkle tree of the same entries (ADR D26); a deployed monitor (ADR D37) keeps signed tree heads, checks every new one against the last with `GET /v1/audit/consistency` and pinned keys, and alerts on a failed or missing check | `TestStoreContract` (tampering one row breaks verification), `TestConcurrentAuditAppendsStayChained`, `TestCheckpointSignsHead`, `TestConsistencyFailsWhenHistoryIsRewritten`, `TestSignedTreeHeadsAreConsistent`, `TestAuditMerkleContract` (memory and Postgres), `test_rewritten_log_is_inconsistent`, `test_audit_monitor.py` (one test per way of tampering) |
| T23 | Leaky kill switch: a revoked user or workload simply gets fresh certificates | revoking by sub or workload always records a block that issuance consults (`principal_blocked`, 24 h unless `block_until`); issuance re-checks the block and the parent's revocation inside the store under the lock revocation takes, and revocation resolves its targets under that lock, so a request racing the kill switch is refused or revoked (CXR-01); Keycloak user disable is the durable stop | `TestKillSwitchBlocksFutureIssuanceByDefault`, `TestRevocationAuthorityAndKillSwitch`, `TestKillSwitchIsAtomicWithIssuance`, `TestKillSwitchUnderConcurrency` (memory and Postgres), `TestKillSwitchCommittedAfterGateRefusesIssue`, `TestCertificateIssuedDuringRevocationIsRevoked`, e2e step "principal_blocked" |
| T24 | Compromised orchestrator reads mail, sends approval prompts or messages for a user outside a live run | the gateway verifies the run certificate on every run route for that route's scope (`mail:read`, `approvals:request`, `notify:send`), bound to the mTLS peer and the token `sub`, with the bank's revocation cache rules; enforce rejects before the handler (`delegation_missing`, `_invalid`, `_revoked`); a notify-only run cannot read mail; a reply with no accepted delegation is dropped and logged (PLAN risk 9) | `TestEveryMailVectorThroughTheGateway`, `TestEachRunRouteChecksItsScopeAndBindings`, `TestEachRouteAsksForItsOwnScope`, `test_gateway_enforce.py`, e2e steps "gateway: the run certificate reads mail" and "revoked run at the gateway" |
| T25 | Repudiation: the user says they never approved, or evidence is assembled from mismatched parts | the receipt signs `approval_jti`, `delegation_serial` and `accepted_at`; the evidence bundle ties the gateway-signed approval, the delegation chain and the receipt by intent hash, user and ids, and the audit segment chains to an entry proven included in a signed tree head (version 2); the segment must run past `accepted_at` + 60 s or to a head not signed before acceptance, so a revocation cannot be cut off it (`audit_segment_short`); `tools/mandate-verify` reports each mismatch by name and answers each dispute question as settled, contradicted or cannot be determined (ADR D38), so that missing evidence is not read as a refusal, nor a receipt as the bank's ledger; malformed amount and audit times fail with named results rather than stopping the report | `test_mandate_verify.py` and `test_merkle_v2.py` (one broken bundle per failure type), `test_verdicts.py` (one bundle per verdict; `test_deleting_a_required_fact_leaves_the_question_open`, `test_malformed_amount_and_audit_times_return_answers`), `Receipt_signs_acceptance_time_and_delegation_serial`, `TestAuditProofSignsTheSegment`, `TestAuditProofUntilEndsAtAcceptance`, e2e step "evidence bundle v4 ... verifies offline", demo step (d) |
| T26 | Evidence export used to read another user's payments, or by a compromised orchestrator | the export is operator only (ADR D27): the bank requires an operator mTLS peer, a token from the operator client and `evidence:read`, which Keycloak gives the operator client only; the operator's client is not an allowed agent on any payment route; each export is logged with operator, peer and subject | `Only_an_operator_peer_and_client_with_evidence_read_may_export`, `Over_http_the_agent_is_refused_and_the_operator_cannot_act_as_an_agent`, e2e step "the orchestrator cannot export evidence" |
| T27 | Insecure transport in production: plaintext Postgres or NATS, http identity endpoints, the bank API on its plain health port, or a misspelt environment silently falling back to dev rules | start-up refusals in every service (below, ADR D33); `/v1` on the bank is served only on the internal mTLS port, matched on the connection's local port | `TestProductionRefusesInsecureTransport`, `TestStrictEnvironmentsRefuseInsecureTransport`, `test_strict_environments_refuse_plaintext_transport`, `Production_and_staging_refuse_each_insecure_setting`, `V1_is_served_only_on_the_internal_port` |
| T28 | A payment that may have been made is reported as not made, so the user pays twice, or it is sent again after the bank forgot its idempotency key | the send is recorded before it happens; afterwards `failed` needs the bank's confirmation (state machine and database CHECK), a refused resubmission or status query is no outcome, nothing is sent later than 23 h after the first attempt (checked again just before the request; replicas need synchronised clocks), and a worker that lost its lease does not send; otherwise the payment is `unresolved`, with the spend reserved and the user told so (ADR D35) | `PaymentOutcomeTests` (one test per case), `Only_the_payments_own_status_rejects_it`, `Postgres_keeps_an_unresolved_payment_until_the_bank_answers`, `test_unresolved_payment_is_reported_as_unknown_then_as_the_bank_answers` |
| T29 | Reconciliation used to forge an outcome or to pay | operator only, as T26, with its own scope `payments:reconcile` that Keycloak gives the operator client only; it closes only an unresolved payment, once, needs a bank reference, refuses an unproven `not_found`, has no bank adapter so it cannot send, and the receipt names it as an operator's record | `Operator_records_settled_or_rejected_once`, `Not_found_needs_the_window_to_have_passed`, `Over_http_the_agent_is_refused_and_the_operator_cannot_act_as_an_agent` |
| T30 | The audit log monitor is used to read the log, or is silenced or reset to hide a rewrite | its identity may call the checkpoint and consistency routes only (`monitor_read_only`) and can hold no other role; keys are pinned locally; `init` never replaces a stored head, a missing one fails, and one that disagrees with `heads.log` fails; an alert fires when no check has succeeded for an hour (ADR D37) | `TestMonitorReadsOnlyTreeHeadsAndConsistency`, `TestMonitorCannotHoldAnotherRole`, `test_a_missing_stored_head_is_not_replaced`, `test_putting_back_an_older_head_cannot_hide_a_rewrite`, `test_another_workload_is_not_asked` |
| T31 | The keeper of the evidence lies: the bank agent's database or its receipt key is compromised | the approval, the certificates and the audit log are signed with keys the bank agent does not hold, so the payee, the amount limit and what the user approved cannot be changed. **Not prevented:** the holder of the receipt key can sign another outcome if it also hides the external bank's signed answer (T32), an acceptance time within the validity of the certificates and the approval, or an invented policy record, and can leave payments out; an old genuine receipt can be put back even without the key. `docs/demo.md` lists what holds and what does not | `test_each_attack_ends_as_stated` (14 attacks, also run on a live bundle by `make demo`), `test_what_stands_outside_the_bank_agent` |
| T32 | A forged or misdirected answer from the external bank decides a payment, or the bank agent misreports the outcome | the answer's signature is checked against pinned keys and it must name this payment and state its consent, amount, currency and payee account; a wrong one leaves the outcome unknown; a legacy payment without a saved account never uses today's registry to bind a signed poll; the final signed answer is exported, and mandate-verify compares it with the receipt using keys from the bank, not from Mandate (ADR D40). **Not covered:** a bank that does not sign (unless signatures are required), and a keeper who leaves the answer out: the question then stays open | `A_wrong_signature_leaves_the_outcome_unknown`, `A_genuine_answer_on_other_terms_leaves_the_outcome_unknown`, `A_poll_expects_the_payment_as_it_was_accepted`, `A_missing_signature_is_no_answer_when_one_is_required`, `test_bank_response.py`, e2e step "the external bank's signed answer" |
| T33 | The MCP server, a client's token or the server's identity is used to pay, to read another user's payments, or to make an agent pay twice | clients' tokens are good at that server only and are exchanged, never passed on; the bank confines the server's identity to two read routes whatever token it holds; the user is the token's `sub`; answers carry no account, receipt or reference text, and an unfinished payment or an outage says not to pay again (ADR D39). **Not prevented:** a client the user authorised reads that user's payments | `The_reader_identity_opens_no_other_route_even_with_a_stolen_token`, `Peer_client_scope_and_audience_are_each_required`, `test_the_clients_token_never_reaches_the_bank`, `test_a_bad_token_is_refused`, `test_an_outage_is_not_an_answer_about_the_payment`, `tests/e2e/mcp_steps.py` |
| T34 | Repeated SVID renewal leaves old HTTP connection pools open until a service exhausts sockets | the orchestrator and MCP server retire each old pool after its last in-flight call and close it then | `test_svid_pool_retirement.py` in both Python services |

## Production start-up refusals

AGENTS.md invariant 6, ADR D33. "Strict" means production and staging (the bank: every ASP.NET
environment but Development and Test). Each refusal names the setting and stops start-up; dev and
test keep the plaintext stack the e2e journey uses.

| Rule | Gateway (`MANDATE_ENV`) | Trust authority (`TRUST_ENV`) | Orchestrator (`MANDATE_ENV`) | Bank agent (`ASPNETCORE_ENVIRONMENT`) |
|---|---|---|---|---|
| R1 environment is an allow-list | production, staging, dev; empty or unknown refused | production, staging, dev; empty means production | production, staging, dev, test (pydantic `Literal`) | Production, Staging, Development, Test |
| R2 Postgres verifies the server | `DATABASE_URL` sslmode verify-full or verify-ca; the `migrate` command too | `DATABASE_URL` the same; the `migrate` command too | `MANDATE_DATABASE_URL` the same (parsed by libpq); the `migrate` command too | `ConnectionStrings:Bank` SSL Mode VerifyFull or VerifyCA; the `migrate` command too |
| R3 NATS is TLS with credentials | every `NATS_URL` server tls://, `NATS_CREDS` set | `NATS_URL` tls://, `NATS_CREDS_FILE` set | `MANDATE_NATS_URL` tls://, `MANDATE_NATS_CREDS_FILE` set | `Bank:NatsUrl` tls://, `Bank:NatsCredsFile` set |
| R4 https endpoints (parsed: scheme https and a host; a bare `https://` is refused) | OIDC issuer and JWKS, Google redirect, auth, token and Gmail URLs, WhatsApp Graph URL, link base, delegation list and JWKS URLs | OIDC issuer and JWKS | OIDC issuer, token, authorize and JWKS endpoints, link redirect, gateway, bank and trust URLs, public base URL (production) | issuer, metadata address, gateway JWKS, VRP API base and token endpoint |
| R5 no plaintext authenticated listener | internal listener is mTLS; `SVID_MODE=insecure-dev` and `SMTP_ALLOW_PLAINTEXT` refused | `SVID_MODE=insecure-dev` refused | `MANDATE_SVID_MODE=insecure-dev` refused (production) | `Bank:SvidMode` must be `files` and `Bank:InternalUrl` https; `/v1` only on the internal port; an unknown SvidMode is refused in every environment |
| Settlement can run | | | | receipt signing key, the openbanking-vrp adapter and its client, signing key and issuer settings |

Delegation settings have their own refusals (unset or `off` mode, http list or JWKS URLs; CXR-11,
CXR-21) in the four services that take part in delegation.

The MCP server (`MANDATE_MCP_ENV`) refuses http for its public address, issuer, token and JWKS endpoints and allowed
origins, and a client secret instead of a key. In every environment it refuses an http bank URL, an empty client list, the bank
agent's audience as its own, and any bank scope but `payments:read` (ADR D39). It has no database and no NATS.

## Residual risks and assumptions

* **The audit log monitor shares the cluster it watches (ADR D37).** Someone who controls the cluster
  can change the log, the stored head, the pinned keys and the alerts together. Only evidence kept
  elsewhere (a witness or RFC 3161 timestamps, task 7) would show it.
* **The Agent Trust Layer adds containment and attribution; it does not replace D3 to D6.**
  Separation of duties, per-call token exchange, policy beside the money and gateway-signed
  approvals constrain an orchestrator compromise while the gateway, bank agent, registry and
  policy remain trusted. The bank agent holds payment credentials and is part of the trusted
  computing base; arbitrary execution there is not contained by its own application checks.
  Delegation narrows what a run may do and makes it revocable and attributable.
* **No per-run proof of possession (D19).** Every run of the orchestrator shares the orchestrator's
  SVID, so anything holding that SVID can present any unexpired orchestrator delegation it has
  copied. TTLs, revocation and the per-payment binding bound the damage.
* **The model picks the scope row (D15).** Classification is model output; it can select the
  pay-bill row but never add a scope, and that row grants nothing the graph did not already do.
* **Revocation latency.** Up to the 30 s staleness bound on the list path (about 1 s on the event
  path). Within that window a revoked delegation may still be accepted.
* **Root key handling.** The root is offline; compromise of the online intermediate needs a new
  intermediate, a new trust bundle on every verifier, and revocation of the old intermediate's
  serial (docs/operations.md).
* **Three verifier implementations.** Python, Go and C# each implement the rules; the gateway and
  the trust authority share the one Go implementation in `libs/go/delegation` (D28). They are held
  to 152 shared golden vectors, a per-rule mutation test in every language, a three-way
  differential test over 844 cases and Go fuzzing, but an input none of these reaches can still
  behave differently.
* **Gateway enforcement depends on its mode.** In `enforce` the gateway refuses a run route without
  an accepted delegation; in `observe` it only logs, and is then protected by D3 to D6 alone.
  Production refuses an unset or `off` mode (CXR-21).

* **Python SPIFFE peer check is post-handshake.** Python's `ssl` module has no verification
  callback, so the orchestrator checks the peer's SPIFFE ID after the TLS handshake and discards
  the response if it is wrong. The request has already reached a peer holding a valid SVID from
  the same trust domain. Deployments that want the check inside the handshake should run the
  orchestrator behind an Envoy/Istio sidecar.
* **Gateway JWKS is on the internal listener**, so the bank agent's SVID is allowed there. It
  cannot use the `/v1` API without a user token for audience `gateway`, which it cannot obtain.
* **The approval prompt is the last line of defence for amounts, when there is one.** Policy pays
  without a prompt below the auto-approve limit to a payee paid before; the orchestrator adds a
  prompt unless the sender check passes (T3, ADR D31, D34), and a compromised orchestrator need
  not add one. There, only the mandate limits, the registry and the delegation ceiling bound the
  amount. When a prompt is sent, the user sees the amount and
  the payee's display name and masked account. The orchestrator supplies that text, but the
  gateway signs it into the approval and the bank refuses an approval whose text is not its own
  registry entry for the payee being paid (T5a, ADR D30). Social engineering of the user is out of
  scope.
* **Display binding is not unique payee identification.** The bank compares the gateway-signed
  sanitised name (60 code points) and masked account (24 code points) with its registry. Distinct
  names with the same retained prefix and accounts with the same masked suffix can match. Control
  replacement also loses information. The intent hash still binds the payee id, but cannot make
  an ambiguous display understandable to the human. The signature attests gateway prompt data,
  not what the WhatsApp client rendered or what the user understood. Confusable letters, zero-width
  and bidirectional format characters are preserved; no Unicode normalisation or grapheme-aware
  cutoff is applied. Supplementary characters count as one code point, not two UTF-16 units.
  Proposed identity/display changes are separate design work; see
  [publication-readiness.md](publication-readiness.md).
* **Not everything bound is shown, and not everything shown is display-sanitised.** The intent
  hash binds the `mandate_id`, and so the account debited, but the prompt does not show it; the
  honest orchestrator refuses when more than one mandate fits (`pick_mandate`). The reference is
  shown verbatim: the gateway rejects only C0 controls and DEL in it (contracts/canonical-intent.md),
  so a compromised orchestrator can put bidirectional or line-separator characters, or misleading
  words, on the line after the payee. WhatsApp formatting markers (`*`, `_`, `~`, backticks) in a
  registry name or reference are rendered as formatting, not escaped. Proposed remedies (showing the
  mandate, sanitising the reference like the display, escaping markup) change the prompt and need a
  decision; they are not implemented.
* **One operator can record a wrong bank answer (ADR D35).** Reconciliation trusts a single operator's
  statement; the receipt and mandate-verify say that it is one, and the bank reference lets it be
  checked. A second approver is not implemented.
* **Paying once also rests on the bank.** Resubmissions inside the window are safe only if the bank
  honours its idempotency key. A user who asks for the same bill again while a payment is unresolved
  starts a new payment with its own approval; the message asks them not to.
* **Payee registration is outside the agent.** It is synced from the bank or done by an
  operator (`import-registry`); the agent has no API to add a payee, by design.
* **LLM provider.** Email text is sent to the LLM API. Choose a provider and region whose data
  terms fit your users (zero retention, in-region processing where required).
