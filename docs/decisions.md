# Design decisions

Publication review (2026-11-29): D30's display binding compares sanitised strings, which can
collide after truncation and account masking and can contain confusables or format characters.
It does not establish a unique visual payee identity. The shared supplementary-character boundary
vector and regression/mutation tests pin the existing code-point contract. No protocol or display
policy is changed in this review. Options requiring architectural decisions are separated from
necessary release fixes in [publication-readiness.md](publication-readiness.md).

Short records of the choices that shape the system, and what was traded away.

**D1. The LLM extracts; it never decides.** A fixed LangGraph state machine, not a ReAct agent
choosing tools. The model fills two schemas (intent classification, bill fields). Payee, amount
checks, policy and approval are deterministic. *Trade-off:* less flexible conversations; new
capabilities are new graph nodes, reviewed like code.

**D2. Payees only from the bank registry.** An account number in an email is never used. This
removes the largest fraud class (invoice redirection) at the cost of a setup step for each new
biller.

**D3. Separation of duties across three services.** Approval signing (gateway), workflow
(orchestrator) and payment execution (bank agent) hold disjoint secrets. *Trade-off:* more
moving parts and cross-service contracts, which is why the contracts are tested in CI.

**D4. Approvals are signed by the party that saw the human.** The gateway verified the webhook
and the phone number, so it signs; the bank agent verifies against the gateway's JWKS, not the
orchestrator's word. The intent hash ties the approval to one exact payment.

**D5. RFC 8693 exchange per call instead of one broad token.** Each call gets a token for one
audience and one scope. *Trade-off:* an extra token-endpoint call per audience/scope pair, cached
until expiry.

**D6. Policy in OPA, evaluated by the bank agent only.** One decision point, beside the money.
The orchestrator asks the bank agent to evaluate (dry run) instead of evaluating itself, so the
two can never disagree.

**D7. NATS JetStream + transactional outbox.** JetStream gives durable consumers, dedupe windows
and backoff with a small operational footprint; Kafka would also work. The outbox removes
dual-write failure modes.

**D8. Postgres everywhere.** Store, queue lease (`SKIP LOCKED`), advisory locks and LangGraph
checkpoints in one well-understood system per service. No Redis.

**D9. SPIFFE via files for C# and Python.** No official .NET SPIFFE SDK; py-spiffe is not yet
mature. spiffe-helper's file contract is the supported path; Go uses go-spiffe natively.

**D10. Open Banking VRP as the reference bank adapter.** A published, FAPI-secured standard with
pre-authorised mandates that fit agent-initiated payments. Indian rails (UPI AutoPay, e-mandate
via a sponsor bank) plug in behind `IBankAdapter`.

**D11. Self-contained C# test runner.** The bank agent's tests use a ~100-line runner instead of
xUnit so the suite builds where NuGet is unavailable. Swapping to xUnit is mechanical
(`[Test]` → `[Fact]`, `Assert` names match).

**D12. Hand-written canonicalisation (RFC 8785 subset).** ~30 lines per language for a flat
object of strings, held to shared golden vectors; general JSON encoders escape differently and
would silently break the hash.

## Agent Trust Layer (D13 to D22)

Wire format: contracts/delegation.md. Outcome: docs/trust-layer/REPORT.md.

**D13. Agent certificates: X.509 path of depth 3, lineage by `parent_serial`.** Every agent
certificate (run and payment) is signed by the trust authority intermediate (CA true, pathLen 0);
the payment sub-agent points at its run agent through the signed claim `parent_serial`, and the
parent certificate travels with it as evidence. *Rejected:* making the run certificate a CA so the
payment certificate chains under it. That needs a per-run signing key in the orchestrator, lets a
compromised orchestrator mint children the trust authority never sees (no audit, no revocation
record) and X.509 path validation cannot express scope or amount narrowing anyway. *Rejected:* a
bearer JWS chain or Biscuit-style token. Both are simpler to parse, and Biscuit has attenuation
built in, but neither matches how platform teams already operate a PKI (roots, intermediates,
revocation lists, path validation), Biscuit has no mature C# implementation, and a JWS chain would
be a fourth signed-token format beside access tokens, approvals and receipts. *Trade-off:* custom
extension parsing and revocation are ours to get right, so all verifiers are held to one set of
golden vectors (D21). Lineage depth is structural (run, then payment) and has no setting.

**D14. Claims in a critical private extension, OID `2.25.319905057644264469046240087723214167632`.**
Under the UUID arc (ITU-T X.667), so no registration is needed. Value: canonical UTF-8 JSON
(sorted keys, no whitespace, no floats) in an OCTET STRING, version `v` = 1. Critical, so a
verifier that does not understand it must reject the certificate rather than ignore the limits.
A new claim format is `v` = 2 under the same OID; verifiers reject unknown versions.

**D15. Scopes come from a fixed table in code; the model can only pick a row.** The orchestrator
maps the classified intent to one of two rows (pay-bill: `mail:read approvals:request notify:send
payees:read payments:initiate`; anything else: `notify:send`). The classification is model output,
so the model can choose the wider row, but it can never add a scope, and the wider row grants
exactly what the pay-bill graph already does today; payee, amount, policy and approval remain
deterministic (D1). The run certificate is therefore issued right after classification inside
`understand`, not before it. The trust authority caps every row with a per-workload allow-list.

**D16. Run agents carry the run's ceiling and currency.** A run certificate with
`payments:initiate` carries `currency` and `max_amount_minor` from orchestrator configuration
(never model output), capped by the trust authority. This gives the payment sub-agent something to
narrow against, so `ceiling_exceeds_parent` and `currency_mismatch_parent` are real checks rather
than checks that cannot fail. The payment certificate's ceiling equals the code-validated amount.

**D17. Two revocation scopes.** `delegations:revoke` (orchestrator) revokes by serial or run_id
only certificates whose `workload` equals the caller's mTLS SPIFFE ID; it is how a run cleans up
at its terminal state. `delegations:revoke_any` (operator client, operator SPIFFE ID only) revokes
by anything, including by sub or by workload, which is the kill switch. *Why:* the orchestrator
must be able to end its own runs, and must not be able to revoke another workload or a user wholesale.

**D18. Revocation model and staleness bound.** Revoked serials go on a signed list (JWS, monotonic
`number`, re-signed every 5 s); verifiers refresh every 10 s, also apply `trust.revoked.v1` events
at once, and fail closed when their newest list is older than 30 s. Revoking a run revokes its
payment certificates. Revoking by sub or workload can add a block (`block_until`, at most 24 h) so
the trust authority also refuses new certificates (`principal_blocked`); the durable kill switch for
a user remains disabling the user in Keycloak. Issuance under a revoked, expired or foreign parent
is refused (`parent_invalid`). *Bound:* a revoked certificate stops working within 30 s
(staleness) in the worst case, about 1 s on the event path; a lost propagation is further bounded
by the TTLs (30 min run, 10 min payment). Renewal issues a new serial and does not revoke the old
one (in-flight calls may still carry it); it expires on its own, and revoking by run_id covers all
serials of the run.

**D19. Bind certificates to the mTLS peer, not per-run proof of possession.** The `workload` claim
must equal the mTLS peer's SPIFFE ID, and the certificate's public key is the caller's SVID key at
issuance. No per-run private key exists anywhere. *Residual risk:* anything that can present the
orchestrator's SVID can present any unexpired orchestrator delegation it has copied, so a
compromised orchestrator pod can replay its own runs' certificates until they expire or are
revoked. The certificates still cannot exceed their ceilings, payees and scopes, and the approval
and registry controls (D2, D4) still apply. Per-run proof of possession is future work; recording
the SVID key now lets a later version require it.

**D20. Header encoding: comma-separated base64url DER.** `Mandate-Delegation: leaf,[parent,]
intermediate`, base64url without padding, at most 8 KiB. *Changed from the brief*, which wrapped a
JSON array of base64url strings in a second base64url: that adds about a third to the size for no
gain. The presented intermediate must be byte-identical to one in the trust bundle, so a verifier
never builds a path through anything it was not given out of band.

**D21. Four verifiers, one set of golden vectors.** Python (reference), Go, C# and later the gateway
each implement contracts/delegation.md section 6, as D12 did for canonical hashing: a shared
library across three languages is not possible, and one hand-written verifier per language is small
enough to review. Every vector's expected reason comes from how it was constructed; a mutation
check (remove one rule, watch a vector fail) is run for every rule in every implementation.

**D22. Rollout: `DELEGATION_MODE` = off, observe, enforce.** The environment variable is the only
source of the mode; the bank agent passes it to OPA as `input.delegation.mode`, and Rego reads it
from there (not from `data.mandate_config`), so policy and service can never disagree. `observe`
verifies, logs and counts but never rejects; production start-up refuses `off`; CI e2e runs in
`enforce`. Inputs without a delegation object keep today's policy behaviour.

*D14 addendum (CC-3). Go cannot handle the UUID-arc OID.* Go's crypto/x509 (through 1.27) refuses
to parse, and cannot create, a certificate whose extension OID has an arc above the int range.
The contract keeps the standards-conformant OID. Go swaps it for an equal-length placeholder
under the ITU-T example arc 2.999 before parsing (offsets and signed bytes unchanged; signatures are
checked over the original TBS) and, when issuing, builds with the placeholder and re-signs the TBS
after swapping the real OID in (services/trust-go/pkg/delegation/oidshim.go). Input that already
contains the placeholder is rejected. Python and C# use the real OID. *Alternative:* an IANA
Private Enterprise Number arc (free, but a registration step) would remove the shim; swap the OID
in contracts/delegation.md, the generator and the shim constants if one is obtained.

*D21 addendum (CC-3). Small utilities are copied, not shared.* services/trust-go copies the gateway's
internal/auth, internal/tlsx and internal/telemetry rather than extracting a shared module: they are
small, each service's module stays independent (own go.mod, own release), and a shared module would
couple the gateway's release to the trust authority's. Each copy names its source in a header comment.
(Superseded by D28.)

*D20 addendum (owner override, OVERRIDES 9c). Header is a JSON array of base64url DER strings.*
The owner chose `["<leaf>","<parent>","<intermediate>"]` with no outer encoding over the
comma-separated form first proposed here; both avoid the doubled base64. Measured: about 3 KB for a
payment chain. All four implementations and the vectors use the JSON form.

*D18 addendum (owner override, OVERRIDES 9a). The kill switch always blocks.* Revoking by sub or by
workload now always records a block that the trust authority consults at issuance
(`principal_blocked`): for `block_until` when given, otherwise 24 hours, renewable by revoking again.
Disabling the user in Keycloak remains the durable stop.

*Open (owner override, OVERRIDES 5, rule 6).* The owner's list puts "no duplicate extensions" in
rule 6 (`bad_extension`). Go's crypto/x509 refuses to parse such a certificate at all, so every
implementation checks for duplicates in R1 (`malformed`) instead, before any X.509 parsing. Kept
pending the owner's decision; recorded in the build log.

*D23 (CX-1 part B, owner: "all findings, safest reading"). Strict readings where the contract did
not decide.* Recorded per finding id (security review findings CXR-01 to CXR-27):
- R1 also covers DER strictness of extensions (no encoded DEFAULT such as critical FALSE or cA
  FALSE; BasicConstraints, KeyUsage, SubjectAltName, SKI and AKI values are exactly one DER value; a
  pathLenConstraint only with cA TRUE) and requires TBSCertificate.signature byte-identical to
  signatureAlgorithm (CXR-22, CXR-13). R1 and R2 compare encoded Names byte for byte (CXR-25).
- R2 enforces the agent profile of section 2: BasicConstraints critical; KeyUsage present, critical,
  exactly digitalSignature (CXR-15). Not enforced: the intermediate's KeyUsage (one shared vector
  bundle cannot carry a negative case) and the subject O/OU/CN naming (no security effect).
  Addendum (CX-5, owner 2026-11-21): both are now enforced in R2 (`untrusted_path`). CX-2 gave
  vectors their own trust bundle, which removes the first objection: the intermediate's KeyUsage
  is present, critical, exactly keyCertSign and cRLSign; an agent subject is exactly O=Mandate,
  OU=agent, CN=<serial_hex> (PrintableString, as Go emits, or UTF8String). Vector
  `cx2_name_other_type_kept` moved from accept to `untrusted_path` deliberately.
- R7 also ties a payment chain's parent SAN to the parent's claims (CXR-08, OVERRIDES 9d).
- R9: a list more than 30 s in the future is not fresh; consumers also check the list's iss
  (DELEGATION_TRUST_ISSUER) (CXR-05). A list with the number already held only refreshes freshness
  and adds serials; the number moves on additions, expiry pruning keeps it (CXR-14).
- Unknown non-critical extensions stay allowed whatever their OID; the Go shim swaps OIDs only in
  extnID fields (CXR-12, CXR-23).
- The idempotent-replay exception tolerates expiry only, and the payment status read is gated the
  same way (CXR-03, CXR-16).
- Events are read from JetStream with an ordered consumer; the signed list stays authoritative
  (CXR-20). Production refuses an unset DELEGATION_MODE (CXR-21).

*D24 (CX-3). The gateway enforces delegations.* The gateway carries a byte-identical copy of the Go
verifier (internal/delegation, held to the trust authority's by a drift test) and checks
`Mandate-Delegation` after the token middleware on the routes that act for a run: mail search and
read and the Google connection (`mail:read`), approval requests (`approvals:request`) and
notifications (`notify:send`). The rejection types are `delegation_missing`, `delegation_invalid`
and `delegation_revoked` (403), with the verifier's reason in the detail. Link invites have no run
and are not gated. The revocation cache is a Go port of the bank's with the same CX-1 rules.
PLAN risk 9 resolved as recommended: in enforce a reply without an accepted delegation (the trust
authority was down, or an unsupported message outside any run) is not sent; the orchestrator ends
the run and logs the reason. The price is a silent failure for the user during a trust authority
outage; the alternative (letting `notify:send` through without a delegation) would let a
compromised orchestrator message any linked user. Addendum (owner 2026-11-21): kept as decided,
with no gateway exception. Each refused reply now increments
`mandate_orchestrator_replies_refused_total{reason}`, so the silent failure pages an operator
(docs/operations.md, "Replies refused by the gateway").

*D25 (CX-3 Task B, owner: "bank plus trust proof"; CX-5 skipped). Dispute evidence.* The bank agent
is the custodian: with each accepted payment it keeps the delegation it verified (header, mTLS
peer, payment and parent serials) and the approval assertion, and its receipt signs `accepted_at`
and `delegation_serial`, so evidence cannot pair the receipt with another delegation or move the
acceptance time. `GET /v1/payments/{id}/evidence` assembles the bundle (contracts/evidence.md) with
the trust authority's `GET /v1/audit/proof` (the log from the first issuance of the serials to the
head, with a checkpoint signed over exactly its last entry). The export is not delegation-gated:
it must stay readable after the run's certificates expire or are revoked, and it is the token
subject's own read-only record. `tools/mandate-verify` checks a bundle offline with public keys
only. Without CX-5 the audit proof is a hash-chain segment that grows with the log (capped at
10,000 entries); a Merkle tree would make it logarithmic. (Superseded in part: D26 adds the Merkle
tree and evidence version 2; D27 makes the export operator only.)

*D26 (CX-5, owner 2026-11-21: "all features"). A Merkle tree over the audit log.* Background, in
brief: RFC 6962 (Certificate Transparency) and its successor RFC 9162 describe an append-only log
whose state is summarised by one hash, the root of a binary Merkle tree over all entries, signed
with the tree size as a "signed tree head". Leaves and interior nodes are hashed with different
one-byte prefixes, so a leaf can never be passed off as a node. Two short proofs, each logarithmic
in the size of the log, then replace reading the log. An inclusion proof (audit path) shows that
an entry sits at a given position in the tree a signed head describes. A consistency proof shows
that the tree behind an older signed head is a prefix of the tree behind a newer one, which is how
a monitor learns the log was only appended to and never rewritten. Decision:
- The hash chain (section 9) stays. Existing rows and tests remain valid and nothing is migrated
  destructively. The tree is built beside it over the same entries, with the leaf input being the
  entry's `entry_hash`. A proven leaf therefore also proves the whole chain segment before it,
  which lets an evidence segment stop at the payment's acceptance and stay small however much the
  log grows (evidence version 2).
- Storage keeps only complete aligned subtrees (`audit_merkle_nodes`, migration 0003), written in
  the audit append's own transaction under the same advisory lock. Any root or proof is computed
  from O(log n) stored nodes fetched in one query. `trust migrate` backfills rows older than the
  migration and is idempotent.
- Every checkpoint is a signed tree head. The payload adds `tree_size` and `root_hash`; the
  existing fields stay, so older readers still work. `GET /v1/audit/inclusion` and
  `GET /v1/audit/consistency` serve the two proofs to mTLS peers on the checkpoint's allow-list.
- Rejected: replacing the chain outright. It would rewrite the hashed form of stored rows, and the
  chain is what keeps an evidence segment checkable entry by entry.
- Rejected: storing every interior node. Incomplete right edges change on every append, so they
  are recomputed instead.
- Verified against vectors from a separate, naive Python implementation of the RFC definitions
  (it pins the RFC 6962 eight-leaf reference root), with tamper tests, a test that a consistency
  proof fails after history is rewritten, and a mutation check for every structural check in both
  verifiers.

*D27 (owner 2026-11-21). Dispute evidence is exported to operators only.* Supersedes the access
paragraph of D25; the custodian, the contents and the receipt claims are unchanged.
`GET /v1/payments/{id}/evidence?sub=` requires three things: an mTLS peer in
`Bank:EvidenceOperatorIds` (default the trust-operator SPIFFE ID, which the bank's handshake now
also accepts), a token whose client is in `Bank:EvidenceAgents` (default `mandate-operator`), and
the scope `evidence:read`. The operator names the user the dispute is about, and a payment of
anyone else is 404. Each export is logged with operator, peer and subject. Keycloak gives
`evidence:read` (audience bank-agent) to the operator client only, never to the agent client. The
operator client is not an allowed agent, so the operator peer can do nothing else at the bank; the
NetworkPolicy admits the operator Job on 8443. The export asks the trust authority for
`?until=<accepted_at>` and returns evidence version 2 (D26). Why: under D25 any holder of a user's
`payments:initiate` token could read that user's whole dispute record, including the approval
assertion, and that includes a compromised orchestrator. Disputes are an operator process, and the
user-facing path is the operator acting on a complaint. Rejected: a delegation-gated export (the
certificates are expired or revoked by the time of a dispute), and a new bank audience for
operators (the existing bank audience with a dedicated scope and a peer check is enough).

*D28 (refactor, owner 2026-11-22). Shared Go code lives in one module, libs/go.* The verifier, token
validation, SPIFFE TLS, telemetry, RFC 9457 problem writing and the revocation list's wire names
were copied between the gateway and the trust authority (D21) and held together by a drift test. A
copy plus a test that detects divergence still means two places to review and fix, and a fix
landing in only one of them was a real risk for security-critical parsing. Now both services
import `github.com/epachayan/agentic-mandate/libs/go` through a `replace ../../libs/go` directive, so each
service keeps its own go.mod and builds alone. A root go.work exists for editors only: builds, tests,
CI and images run with GOWORK=off, because a workspace hides go.sum gaps (found while doing this:
`go work sync` raised the gateway's pgx version without updating its go.sum). The Go images now
build from the repository root (`docker build -f services/<svc>/Dockerfile .`). Cost: the two
services release together when libs/go changes, which they did in practice anyway.

*D29 (refactor, owner 2026-11-22). One layering and one vocabulary in every service.* Before the
refactor, business rules sat in HTTP handlers (the trust authority's issuance, the bank's evidence
export), stores were one large interface each, the C# verifier was one 1,116-line class with a
251-line method, and names varied between services (Cert, Idem, Sub, API, kw, dlg). For a codebase
that security reviewers are expected to read, each rule should live in one place and be tested
there. Now every service has the same layers (transport, use cases, domain, infrastructure, see
CONTRIBUTING "Code structure and naming"): handlers parse, call one use case and map its result;
stores are composed of role interfaces and consumers depend on the role they use; every rule of the
delegation verifier is its own method; and identifiers follow one glossary. The refactor changed
no behaviour: wire formats, contracts, vectors, problem types, statuses and audit hashes are
byte-identical, the 152 golden vectors and the 844-case three-way differential pass unchanged, and
existing tests changed only where a symbol was renamed or moved. Linters enforce the rest: ruff
and mypy for Python, golangci-lint (with revive doc comments and a complexity bound) for Go, and
dotnet format for C#. Rejected: a rewrite of the verifier per language into a shared generated
form (the three independent implementations are the point of the differential test), and
standards changes (C2SP checkpoints, RFC 8785 audit hashing) in the same branch, which go to a
later branch so the refactor stays checkable as a pure refactor.

*D30 (fix, owner 2026-11-22). The approval binds what the user was shown.* The approval prompt's
payee name and masked account came from the orchestrator and were not covered by `intent_hash`,
which binds only the payee id. A compromised orchestrator could therefore ask the user to approve
"BESCOM" while the intent, and the signed approval, named another registered payee. Now the
gateway signs the sanitised text it put in the prompt as the assertion's `display` claim
(contracts/tokens.md section 2), and the bank agent, which holds the registry, accepts the
approval only if that text equals the same sanitising of its own payee's display name and masked
account; otherwise the approval is invalid (`display_missing`, `display_mismatch`) and the payment
still needs one. The sanitising rule is pinned by shared vectors that the gateway and the bank both
test (`contracts/testdata/approval-display-vectors.json`). The check sits beside the money and
needs no new call from the gateway to the bank. Rejected: having the gateway fetch the payee from
the bank (a new dependency and a new token audience for the gateway), and hashing the display into
the intent (it would change the canonical intent and every intent vector for a value only the
approval needs). Rollout: assertions without `display` are refused, so the gateway must be
deployed first; an assertion lives 15 minutes, so the window is short and fails closed (the user
is asked again). The evidence verifier does not check `display`, since an evidence bundle carries
no registry entry; the bank has already enforced it before accepting the payment.

*D31 (fix, owner 2026-11-22). Code, not the model, decides amount, currency and whether to ask.*
Three checks between the model and the money were weaker than docs/security.md claimed. The
"amount must be printed" check accepted any number in the email, so a hallucinated or injected
"2026" or "20" (from "Oct 2026", "Due 20 Nov") passed; a missing currency defaulted to INR; and any
sender's email naming a registered biller could be paid without a prompt when the payment was
small and the payee known. Now the amount must sit next to a rupee mark (before it, or "INR" or
"rupees" after it, not as the tail of a word); the currency is read in code from the amount text,
and a bill with no rupee mark, or whose model-reported currency disagrees, is dropped; and when
policy would pay without asking, the orchestrator asks anyway unless the sender's registrable
domain label is the payee's own (a word of its registered name or an alias, or an alias written as
one word). The orchestrator can only add an approval; the bank's policy still decides. Accepted
cost: a bill the user forwards from their own address always needs one tap to approve (owner's
choice). Limits: the From header is not authenticated (the gateway does not check DKIM), so a
spoofed sender can still be auto-paid below the limit; the payee is still registered and the
mandate's limits still hold. The label rule has no public-suffix list; it knows the common
second-level suffixes (co.in, gov.uk and similar). Rejected: matching any token of the domain
(look-alikes such as bescom-billing.example would pass) and binding senders to payees in the bank
registry (the registry has no sender data today; a later item).

*D32 (bank settlement, owner 2026-11-22). A payment owns the bank instruction accepted for it.*
The creditor account and canonical VRP initiation JSON are stored with the payment when policy and
approval checks accept it. The first send still verifies that the live payee is active and the
mandate is authorised and unexpired; after any possible send, all retries use the stored snapshot
and the same idempotency key. This prevents a registry edit from redirecting a retry and prevents
a removal from abandoning an outcome-unknown payment. Existing rows with no snapshot keep the
legacy lookup path and require reconciliation if their registry record is missing. Any response
parse error after a request was sent is outcome-unknown; pre-send parse errors remain transient.
Unexpected settlement errors are counted and bounded. At acceptance commit, the bank locks and
re-checks the mandate's status, validity, currency and ceilings, and uses the locked period limit,
so policy evaluation cannot race a revocation or limit reduction. Rejected: re-reading the live
registry for uncertain retries, because mutable data must not change or strand an instruction that
may already have reached the bank.

*D33 (security review, owner 2026-11-23). Production refuses plaintext transport and unknown
environments.* Invariant 6 said production start-up refuses insecure settings, but each service
checked only some of them: the trust authority refused the literal `sslmode=disable` and nothing
else (an absent sslmode means `prefer`, which falls back to plaintext), no service refused
plaintext NATS, the gateway ran its production checks only for the exact value `production` (so
staging and a typo got none), the bank accepted any SvidMode other than `files` and then served its
internal listener in plain HTTP, its `/v1` API also answered on the plain health port, and a bank
replica without a receipt key or bank adapter started and silently never settled. Now every
service applies the same rules in production and staging (docs/security.md "Production start-up
refusals"): R1 the environment is an allow-list, R2 Postgres must verify the server certificate
(verify-full or verify-ca, parsed as a URL or key=value string, never by substring), R3 every NATS
server is tls:// and a credentials file is set, R4 identity, mail, bank and service endpoints are
https, R5 no authenticated API listens in plaintext. The Go checks live once in
`libs/go/prodconfig` (D28). The bank serves `/v1` only when the connection's local port is the
internal port; the Host header is not used because the caller controls it. Its `migrate` command
no longer builds the whole host, so the migration Job needs only the database secret (it could not
start in Production before, because the Job has no DELEGATION_MODE). The orchestrator's
`MANDATE_NAME_FILE` now wins over `MANDATE_NAME`, as documented. Consequences: operators must run
NATS with TLS and per-service creds, give Postgres URLs `sslmode=verify-full` with the CA, and
mount the WhatsApp verify token from a Secret; the production overlay does this. Dev and test keep
plaintext so the e2e journey runs unchanged. Rejected: applying the refusals to production only
(staging holds real-looking tokens and is where a misconfiguration should be found first), and
matching the bank's port with `RequireHost` (it matches the Host header). Follow-up (review,
2026-11-23): every `migrate` command now applies R1 and R2 before it opens Postgres (the gateway
and trust migrate commands did not, so their migration Jobs, which set no environment and so run
as production, accepted plaintext), through `prodconfig.Migration`; and every R4 check parses the
URL and requires a host, where some still matched the `https://` prefix and accepted a bare
`https://`.

*D34 (fix, owner 2026-11-29). A payee's name under any suffix is not the payee's domain.* An
adversarial review found that D31's label rule ignored the public suffix: `bescom.xyz`,
`bescom.co.uk` and `notices.bescom.top` all yielded the label "bescom" and skipped the approval
prompt. Unlike a spoofed From header, such domains can be registered by anyone and pass DKIM and
DMARC. Now the sender's domain must end in a public suffix from an operator-configured list
(`MANDATE_AUTOPAY_SENDER_SUFFIXES`; default the Indian `.in` second-level suffixes and `.com`), and
the label registered directly under the longest matching suffix must name the payee. Any other
suffix asks the human. An empty list makes every emailed bill ask. The list is configuration, never
model output; dev and the e2e journey add the reserved `example` suffix their fakes use. Limits,
unchanged in kind: anyone can still register the payee's name under an allowed suffix if the
payee has not (`bescom.in` for a payee at `bescom.co.in`), an alias that is a common word
(`electricity`) matches `electricity.in`, and the From header is still not authenticated. The real
fix remains binding sender domains to payees in the bank registry (D31's later item). Rejected:
bundling the full public-suffix list (it says where registrations happen, not who owns a name, so
`bescom.xyz` would still pass), and disabling sender-based auto-payment outright (owner's choice
to keep it for the default suffixes).

## Payment outcomes (D35)

*D35 (fix, owner 2026-12-29). A payment that may have reached the
bank is never recorded as failed or rejected without the bank's word.*

**Problem.** The settlement worker signed a final receipt it could not support in six cases, and could
send a payment again in a seventh. Each was reproduced against the code at f52844e with a fake bank:

| # | Case | Recorded before |
|---|---|---|
| 1 | every reply lost until `MaxUnknownOutcomeAttempts` (about 3 h) | failed, `outcome_unknown` |
| 2 | seven lost replies, then one 503, 401 or token outage (the shared attempt counter meets the lower transient cap) | failed, `bank_unavailable` |
| 3 | crash after the POST and before the save; the payee is suspended before the restart | failed, `payee_unavailable` |
| 4 | repeated unexpected errors while handling the reply | failed, `internal_error` |
| 5 | a lost reply, then a 4xx on the resubmission | rejected |
| 6 | a status poll answered 403, 404 or 408 | rejected |
| 7 | the worker is down past the bank's idempotency window (24 h for Open Banking) | the payment is sent again |

The user was then told "No money left your account", the period reservation was released, and step 3
of the reconciliation runbook made the worker send once more after the window. The worker also claims
50 payments under a 2 minute lease with a 20 s bank timeout, so a slow batch could outlive its lease
and two workers could send the same payment.

**Decision.**

1. *Record the send before sending.* A new column `first_sent_at` is saved, version-checked, before
   the first POST, and every later POST is preceded by a version-checked save too. The status itself
   still changes only with the outcome, so events keep their order. A worker whose save fails does
   not send, which also closes the expired-lease race. The marker is cleared only when that first attempt provably
   never left (no connection, no token) or the bank refused to process it (401, 429). Once an
   attempt was ambiguous it is never cleared.
2. *Final states need proof.* With `first_sent_at` set, `failed` is reachable only through
   reconciliation; the state machine and a database CHECK (`payments_failed_needs_proof`) both hold
   this. `rejected` needs the bank's rejection of a first, unambiguous attempt, or a
   `Rejected` status for the payment itself. A 4xx on a resubmission or a status poll is not an
   outcome, and neither is a 408. A 503 to a POST counts as ambiguous, because a proxy can send it
   after the bank acted (question A, accepted). Registry checks apply only before the first send.
3. *A new non-terminal state, `unresolved`.* A payment enters it when the attempts run out, when
   unexpected errors repeat after a send, when the resubmission deadline passes, or when status
   polls have had no answer for 6 h. It leaves only
   to settled, rejected or failed.
4. *A resubmission deadline by time, not only by count.* No POST is made later than
   `first_sent_at` + 23 h (the 24 h window less a margin; configurable downwards only). The worker
   checks it, and the adapter checks it again after it has a token, immediately before the POST.
5. *Reconciliation.* With a bank payment id the worker keeps polling, slowly. Without one there is
   no automatic answer: Open Banking VRP v3.1.10 looks a payment up only by `DomesticVRPId`. An
   operator asks the bank and records the answer through `POST /v1/payments/{id}/reconciliation`,
   under the D27 rules (operator mTLS peer, operator client) with a new scope
   `payments:reconcile`, an Idempotency-Key, and a required bank reference. It accepts settled,
   rejected or not_found; not_found becomes `failed` and is refused until the 24 h window has
   passed, or if the bank has acknowledged the payment with an id. It cannot create or send a payment. The runbook's SQL update is removed.
6. *The reservation is held.* `unresolved` counts towards the period limit.
7. *Receipts and evidence.* `unresolved` gets a signed interim receipt (`status: unresolved`), so
   evidence can be exported during a dispute; the final receipt replaces it. A receipt settled by an
   operator says so (`resolved_by`) and carries the bank reference. mandate-verify accepts the
   status and reports the outcome as not determined, never as paid or unpaid.
8. *The user is told the truth.* On `unresolved`: the outcome is not known yet, the bank is being
   asked, do not pay this bill again. A second message gives the final result. "No money left your
   account" is sent only for a proven failed or rejected payment.
9. *Late messages need a certificate.* A run certificate lives 30 minutes and an expired one cannot
   be renewed, so the enforcing gateway would refuse these messages. The orchestrator gets a new
   certificate for the same run from the existing default row of the scope table, which grants
   `notify:send` only. If the trust authority is down the message is refused and counted (D24).

**Migration (0004, expand then contract).** Add the column, the status, the receipt rule and the
index changes. Backfill `first_sent_at = created_at` for every non-terminal payment a worker has
ever claimed (`version > 0`): it may have been sent. Consumers that read the status (orchestrator,
event schema) are deployed before a bank that emits it. Every old settlement worker must be stopped,
with no request in flight, before 0004 runs, and must not be started again: an old replica does not
record its sends. The CHECK protects only the rows the backfill marked; it cannot see an unrecorded
send by an old replica that claims a payment later.

**Existing tests that changed.** `Unparseable_201_body_counts_attempts` asserted case 1 and now
expects `unresolved`. `Error_mapping` asserted that a 503 to a POST is transient and now expects an
unknown outcome.

**Rejected.** Raising the attempt cap (delays the false receipt, does not prevent it). Leaving the
payment `submitted` for ever (hides it from the user and from operators). Treating a missing answer
as failed after a longer wait (time is not the bank's word). Automatic resubmission under a new key
(it is a second payment).

**Trade-offs.** Some payments stay open until a person acts, and hold the user's period limit
meanwhile. The guarantee against paying twice rests on the bank honouring its idempotency key inside
the window; Mandate cannot prove that alone. An operator can record a wrong answer: the receipt then
names it as an operator's statement, not the bank's.

**Limits.** The hour between 23 h and 24 h has to cover the clock difference between replicas, the 20 s
request timeout and any pause of the process between the last check and the send. Replicas need
synchronised clocks. A process suspended for longer than the rest of that hour at exactly that point
could still send late: no check on our side can prevent it, only the bank refusing old requests.
Nothing stops the user from asking for the same bill again in a new message while the
first payment is unresolved: that is a new run with its own approval (T6a), and only the message
"do not pay this bill again" and the held reservation stand against it. The reservation counts in the
period in which the payment was accepted, not in later ones. One operator is enough to
record `not_found` (question C, accepted for this reference system).

## Decision evidence (D36)

*D36 (owner 2026-12-29, implemented 2026-12-30). Record what decided each payment.*

**As built.** Two points differ from, or add to, the design below. The policy bundle is a gzip archive with
stored (uncompressed) blocks: zlib builds compress differently, so a compressed archive had other bytes on
Windows and Linux and the release check failed. And the all-or-none database constraint tests the version
for NULL explicitly, because a CHECK that evaluates to NULL passes. The test that replaces the running
bundle was run by hand (a second OPA with a changed policy was refused); the automated test pins another
release against the running one. Test names are in [testing.md](testing.md).

**Problem.** At `f52844e`, `Mandate.Bank.Domain/Policy.cs` records only `allow`,
`require_approval` and `reasons`. `PaymentService.cs` does not save the decision with the payment.
`Mandate.Bank.Infrastructure/Policy.cs` discards everything outside OPA's result. Kubernetes,
compose and the e2e runner load loose policy files; Kubernetes enables console decision logs,
but none provides a durable acceptance-linked decision record. Both `policy/payments.rego` and
`policy/data/mandate_config.json` affect the answer. The orchestrator's `config.py` selects the
model; `llm.py` has unversioned prompt constants and returns structured fields without response
metadata. Today's evidence proves authorization and attribution, not the policy or extraction
that preceded acceptance. These observations concern the baseline, not task 1's implementation.

**Decision.** After D35 merges, task 2 adds evidence
version 3. C2SP checkpoints move to version 4.

1. *Identify the policy OPA used, including its data.* Use one immutable, unoptimized snapshot
   bundle named `mandate`, containing all payment Rego and data, with no loose-file overlays or
   other bundles. Its manifest owns the whole data namespace. Build a sorted content inventory:
   an array sorted by ASCII path, of objects with `path` (bundle-relative ASCII path) and `sha256` (base64url without
   padding over exact file bytes). It includes every Rego module and JSON data document,
   initially `payments.rego` and `data.json` containing `mandate_config`; the builder checks that
   this data equals the source config. No tests, generated manifest, signatures or inventory file
   enter that array. Define `policy_hash = base64url_nopad(SHA-256(UTF-8(JCS(inventory))))`.
   Archive the inventory and exact source bytes in the release artifact store by this hash.
   Manifest `revision` is exactly that hash, avoiding a self-referential archive hash.

   The trusted release build independently checks that the archive contains precisely the
   inventoried policy/data and no extra policy inputs, and emits the bank's expected hash from
   the same artifact. Pin the bundle artifact in deployment; disable policy/data mutation and require
   a deployment to change revisions (polling, if used, serves only that immutable artifact).
   Ask `POST /v1/data/mandate/payments/decision?provenance=true`
   on every evaluation and persist that response's `provenance.bundles.mandate.revision` and OPA
   version. Never fetch provenance in a separate request. Accept only the configured bundle name,
   revision and tested OPA version, with a well-formed decision. Missing, extra, stale or mismatched
   provenance is `policy_provenance_invalid`: fail closed before acceptance, hold no reservation
   and send nothing. Configuration must not turn this into observe mode in production or staging.

   OPA's [Data API provenance](https://www.openpolicyagent.org/docs/rest-api#provenance) includes
   activated bundle revisions and engine version in the response. Its
   [bundle manifest](https://www.openpolicyagent.org/docs/management-bundles#bundle-file-format)
   carries a publisher-selected revision; a revision is not an OPA-computed content hash.
   [Bundle roots](https://www.openpolicyagent.org/docs/management-bundles#bundle-file-format)
   define ownership, and bundle-managed policy/data normally resist REST modification. Our build,
   immutable deployment and access restrictions establish the content-to-revision link. OPA and
   the bank remain trusted computing base; provenance is their report, not remote attestation.

   | Alternative | What it establishes | Decision and mismatch handling |
   |---|---|---|
   | Bundle revision plus same-response provenance | Which activated release OPA reports for this query; our checked inventory identifies that release's code and data | Chosen; unknown revision or engine version fails closed |
   | Digest stored in policy data and returned with the decision | Which digest value the evaluated rule read, provided the rule actually returns it | Rejected alone: edited Rego/data can keep an old digest; missing/mismatch would still have to fail closed |
   | Bank hashes mounted files | Which bytes the bank can read at that moment | Rejected as execution proof: OPA may have loaded older bytes; disk hash mismatch fails readiness but disk agreement cannot validate an evaluation |

   Console logs are diagnostic only. [OPA decision logs](https://www.openpolicyagent.org/docs/management-decision-logs)
   can carry input, result, bundle revision and a decision id; record a returned id when available,
   but do not depend on asynchronous log delivery for the acceptance transaction.

2. *Capture the input actually sent.* Create the snake_case `PolicyInput` JSON once, with the
   existing null-omission rules, and canonicalize that object with full
   [RFC 8785 JCS](https://www.rfc-editor.org/rfc/rfc8785.html#section-3.2). Send those canonical
   bytes as the value of the HTTP `input` member. Hash only that value, excluding the HTTP wrapper,
   URL and headers: `input_hash = base64url_nopad(SHA-256(input_bytes))`. Store the canonical UTF-8
   bytes alongside the hash, not a second serialization of a mutable object. Reject duplicate
   members, invalid Unicode, nonfinite numbers and non-integer numeric inputs; bound integers to
   the exactly representable range `[-9007199254740991, 9007199254740991]` before OPA. Preserve array
   order and string code points; omit optional fields rather than invent defaults. The flat-string
   intent canonicalizer (D12) cannot be reused without extending and testing nested objects,
   arrays, booleans and numbers.

   Store the input so an operator can recompute the recorded decision using the archived policy
   and pinned engine. It retains subject id, actor client id/scopes, payee id, amount/currency,
   mandate limits and usage, prior-payment count, approval-validity flags, verified delegation
   claims and evaluation time. No email body, user message, raw prompt, tokens, bank credentials,
   account numbers or model response enter this record. Apply D27 operator-only export, existing
   database protections and the same lifetime as the payment's evidence (owner's
   answers below). Erasing the input later makes recomputation unavailable; a hash
   alone does not restore it. Policy source artifacts contain configuration, not per-user input.

3. *Record the submit decision that led to the committed payment.* A dry-run `evaluate` is not
   evidence of acceptance. Persist the successful `submit` evaluation's exact input, policy
   identity, engine version and result in the same transaction as payment, approval consumption,
   idempotency row, reservation and outbox event. Store the full result (`allow`,
   `require_approval`, ordered `reasons`) and evaluation time. An OPA allow still needs the
   existing locked mandate/period checks (D32); record their accepted outcome and the actual
   locked mandate values and spent amount separately as `commit_checks`. Do not claim the earlier
   OPA input was the locked snapshot. A refusal at commit creates no accepted-decision record.

   An idempotent replay returns the original record and never re-evaluates or replaces it, even
   after a policy/configuration change. In a concurrent insert race only the winning transaction's
   evidence survives; the losing request returns the winner. Settlement, reconciliation and D35's
   interim/final receipt replacement reuse the same immutable acceptance record. Policy changes
   cannot rewrite what accepted an existing payment.

4. *Label extraction provenance as a claim.* Choose an optional, bounded `extraction_claim`
   object on the payment submission. It contains `source: orchestrator_claim`, configured model
   identifier, provider-reported model identifier (nullable), provider request id (nullable), and
   `prompt_hash`. Define the prompt hash over a versioned JCS descriptor containing exact system
   prompt constants, human-message template, truncation limits and structured-output JSON schemas
   for both classification and extraction. Archive that descriptor with the orchestrator release;
   exclude substituted user/email text. Capture the metadata at extraction and checkpoint it so a
   resumed run does not claim today's configuration for yesterday's extraction. None comes from
   model-generated structured fields. A provider alias can drift; configured and reported names
   remain claims, not proof that a provider ran a particular model or prompt.

   Missing metadata does not grant or remove payment authority: record an explicit
   `availability: unavailable` with reason `not_supplied`, or `legacy_checkpoint`. A supplied claim
   has `availability: supplied`; required model/prompt fields must then be present and bounded,
   else the request is malformed. Optional provider fields remain explicit nulls. The bank never
   fills gaps from its own current configuration. Preserve the first accepted claim on replay;
   exclude it from the payment's existing authority/idempotency fingerprint so retrying with new
   metadata cannot change an accepted payment or create a second one.

   Binding its digest into the trust authority's payment-certificate audit entry would establish
   that the orchestrator made the claim by issuance time, with an independently logged copy. It
   would still not establish truth, would extend trust issuance/audit contracts and couple
   reissuance to extraction metadata. Reject that option for task 2; the signed bank receipt
   binds the claim the bank received at acceptance. Keep D19's shared-SVID limitation explicit.

5. *Keep evidence out of authority.* Pass extraction metadata in a separate application value
   used only after authorization to build the evidence record. It never enters `PolicyInput`,
   fixed scope mapping, configured ceilings, registry matching or payee selection. The
   existing `test_no_model_output_can_add_a_scope` and
   `test_adversarial_understanding_cannot_widen_the_run_certificate`
   (`services/orchestrator-py/tests/test_delegation.py`) remain regression tests. Add proposed
   `test_extraction_provenance_cannot_change_authority` there: vary every metadata field and its
   absence while holding extraction fixed, then compare scopes, ceiling, payee and payment intent.
   Add proposed bank `Extraction_claim_is_absent_from_policy_input` in `ServiceTests.cs`, comparing
   the complete serialized input against a field allow-list and asserting identical authorization
   decisions across metadata variants. Both must fail when metadata is wired into authority or
   forwarded to OPA. These are required tests to implement, not claims about tests existing today.

6. *One receipt digest binds the record.* Define `decision_evidence` schema version 1 as one
   immutable object: payment id, subject, intent hash, accepted_at, query path, policy hash,
   inventory, same-response provenance, canonical input as a JSON object, input hash, evaluation
   time, decision result, `commit_checks` and extraction claim/availability. Each field is required;
   explicit null is permitted only where specified above. Use JCS and the same base64url SHA-256
   convention to compute `decision_evidence_hash`. Receipt claims directly include
   `decision_evidence_version: 1` and `decision_evidence_hash`; all detailed values live in the
   bundle's `decision_evidence`. The receipt's existing ids, intent hash and acceptance time must
   equal the record's. Store canonical evidence bytes so export does not rebuild old claims.
   D35 interim and final receipts carry that same digest; outcome and resolution provenance stay
   in the receipt under D35, outside the acceptance object.

   Version 3 exports retain version 2's audit/Merkle format and add this record. Verify its schema,
   receipt binding, input hash, inventory hash, provenance revision, identity bindings and accepting
   result (`allow: true` plus successful commit checks). Do not require an archived policy artifact
   to check integrity; replaying Rego is a separate audit exercise, not a new offline verdict.
   Engine reports and commit checks remain bank assertions. Versions 1 and 2 retain their original
   verification rules and report decision evidence as unavailable. Prevent downgrade: a receipt
   containing either new decision claim requires bundle version 3 and both claims; wrapping that
   receipt in version 1 or 2 must fail. Legacy receipts without either claim can still verify.

7. *Name failures.* Add `decision_evidence_missing` for a version 3 bundle/receipt with an absent
   record, required member or digest claim. Add `decision_evidence_mismatch` for a changed value,
   malformed supplied value, hash/identity/provenance mismatch, non-accepting result or downgrade
   attempt. Check presence first, then schema and binding. An explicit valid `unavailable`
   extraction claim passes integrity with a visible limitation; deleting that availability value
   fails. Do not present it as authenticated model provenance or as a failed payment. Preserve
   existing receipt, approval, certificate and audit failure names and D35's unknown-outcome rule.

8. *Migration and required tests.* Migration `0005` adds nullable canonical evidence bytes/hash
   and an evidence schema marker to payments, with an all-or-none constraint. Existing rows stay
   legacy; do not fabricate history or re-sign old receipts. New code requires a complete record
   for every newly accepted payment. Deploy the verifier accepting version 3 first, then migrate,
   then replace all old bank replicas (API and settlement) before enabling version 3 acceptance/export; old
   writers must be drained, not allowed to create new unevidenced payments indefinitely. Legacy
   in-flight payments settle using the legacy receipt/bundle path. Receipt replacement must not
   erase the digest. Contract changes and updates to security, testing, API, service READMEs and
   operations belong to the later implementation commit, together with code.

   | Required proposed test and location | Negative cases and mutation that must make it fail |
   |---|---|
   | `Policy_provenance_must_match_the_activated_bundle` (`bank` `InteropTests.cs`, real pinned OPA integration) | Different/missing revision, extra bundle, missing version, absent result; remove each response validation in turn; load a different valid bundle and query during replacement to check response/result pairing |
   | `Policy_inventory_covers_code_and_data` (contract tools) | Change Rego, config, add an unlisted module/data file; omit each inventory/manifest validation in turn |
   | `Decision_input_canonical_bytes_are_the_sent_bytes` (`bank` infrastructure tests and shared vectors) | Nested ordering, Unicode, optional omission, booleans, array order, integer boundaries, duplicate keys and invalid values; bypass canonicalization/validation or hash a reconstructed input |
   | `Submit_saves_only_the_winning_acceptance_decision` (`bank` service and Postgres integration) | Dry-run then changed policy, mandate change, period race, duplicate key race, commit failure and restart; bypass transaction coupling or overwrite on replay |
   | The two invariant tests in point 5 | Vary supplied/missing metadata; inject it into OPA input, scope mapping, ceiling or payee selection one at a time |
   | `test_extraction_claim_survives_restart` (`orchestrator` delegation/workflow tests) | Change model/prompt config after checkpoint; bypass persisted metadata, source it from model output, or silently fill missing metadata |
   | `test_decision_evidence_missing` and `test_decision_evidence_mismatch` (`tools/mandate-verify`) | Delete every required member/claim and alter each scalar, input, result, inventory and extraction value; independently bypass presence, digest, input hash, inventory hash, identity, accepting-result and downgrade checks |
   | `Receipt_preserves_decision_digest_through_resolution` (`bank` settlement/evidence tests) | Interim/final/operator receipts, tampered export, legacy rows, round trip and partial/null database records; drop digest propagation or the all-or-none constraint |

   Every mutation requires a passing baseline, one removed rule, a named failing test, restoration
   and a passing baseline. Shared full-JCS vectors must agree between bank and offline verifier;
   this does not change delegation verification rules or their three-way differential contract.
   Keep existing v1/v2 fixture tests unchanged. Extend new-payment receipt/export expectations
   only where version 3 and the digest are now required; enumerate each changed existing test and
   its reason in the implementation commit and PR. Run relevant suites, `make test`, `make lint`
   and deployment rendering then; this documentation proposal does not claim they passed.

**Trade-offs and rejected options.** Full input retention permits recomputation but keeps personal
financial data longer and enlarges exports. A digest without the input was rejected because it
cannot reproduce a decision. Storing only the dry-run answer was rejected because approval,
time and spend can change before submit. An independently logged extraction claim would improve
chronology at cross-service cost, while proving no model execution. Policy bundles add build and
deployment work, and mismatches cause an outage by design (invariant 3). Reject accepting a
mounted-file digest or unchecked revision as proof, and reject treating model metadata as policy
input. Receipt binding detects later alteration under the bank key's trust assumptions; a
compromised bank/OPA or receipt signer can lie. Policy reconstruction does not prove the external
bank's ledger or what the user actually read. D35 outcome guarantees remain separate.

**Owner's answers (2026-12-29).** The immutable policy bundle and the strict revision and engine
pinning are accepted: a mismatch refuses the payment. The full decision input is kept exactly as long
as the payment and its evidence, with the same operator-only access. No length is set for either
today: payments are not purged, and receipt keys stay published for at least 400 days. If a purge is
added later, it must remove both together. Missing extraction metadata, including that of resumed
legacy runs, is recorded as unavailable and does not block the payment.

**Before task 2 starts.** Check the verification and deployment details on the integration commit that
contains D35. The OPA and RFC sources above were read on 2026-12-29; OPA 1.10.1 behavior still needs
the integration tests listed here.

## Audit log monitor (D37)

*D37 (owner 2026-12-29). A scheduled job keeps the trust authority's signed tree heads and checks that
each new one extends the last.*

**Problem.** D26 lets anyone holding an older signed tree head detect a rewritten log, but nothing kept
those heads. A rewrite would have gone unnoticed.

**Decision.**

1. *One small program, the same check.* `tools/audit-monitor` fetches the current head and the
   consistency proof, and calls the code behind `mandate_verify.py consistency`. It runs every 10
   minutes as a CronJob. The stored head moves only after a successful check, so a failure repeats
   until someone investigates.
2. *Its own identity, confined by the trust authority.* Every allowed mTLS caller can read audit
   entries, which name users and runs. The monitor (`MONITOR_IDS`) may call the checkpoint and
   consistency routes only; every other route, including any added later, answers
   `monitor_read_only`. Start-up refuses a monitor that is also an issuer, an operator or has scopes.
   It is not the operator identity, which can use the kill switch.
3. *Pinned keys.* The keys that sign tree heads come from a ConfigMap that an operator fills. Fetching
   them from the trust authority would let a compromised one vouch for itself.
4. *Nothing resets it quietly.* `init` stores the first head once, is started by hand, and refuses if
   any head was ever stored. A missing head fails the check. The stored head must also agree with the
   end of `heads.log`, which keeps the head at every accepted size, so putting back an older head alone
   cannot hide a rewrite. The one accepted difference is a head exactly one entry behind, which a crash
   between the two writes leaves; the newer entry is then used.
5. *Two alerts.* A check job that ended as failed (a good retry does not count as a failure), and no
   successful check for an hour, which fires after about 70 minutes. The second covers a monitor that
   was stopped, never initialised or cannot reach the trust authority. Exit 1 (tampering suspected) is
   not retried; exit 2 (nothing could be checked) is.

**Rejected.** Running the check inside the trust authority (it would be checking itself). Using the
operator identity (far more power than reading). Resetting to the current head when the stored one is
missing (that is what an attacker would want).

**Limits.** The monitor checks that the signed tree heads it is shown extend the ones it kept. It says
nothing about entries before the first stored head, or about entries that were never logged. It does not
recompute the stored entries, cannot tell an idle log from one that stopped recording, and cannot see a
different log shown only to others. A rewrite and its repair between two runs go unseen. Putting back
both state files together also goes unseen, unless someone compares them with a head kept elsewhere. It runs in the same cluster: someone who controls the cluster can change
the pinned keys, the stored head and the alerts together. An outside witness
that compares heads would add an independent check; RFC 3161 timestamps would prove when a head existed,
not that everyone saw the same log. Both stay in task 7.

**Cluster trial (2026-12-30).** Run in a throwaway k3s v1.33.6 with SPIRE, the CSI driver, enforced
NetworkPolicies and restricted pod security, from the manifests in `deploy/k8s/base`. `init`, an unchanged log and a
grown log passed. After the stored tree was rewritten in the database, the job failed once, without a retry, with
`tampering_suspected`, and the next check failed again. Different from production: a stand-in for Keycloak that
serves one key, Postgres and NATS without TLS (`TRUST_ENV=dev`), one node, locally built images, and no Prometheus,
so the alerts were not exercised there. The trial found that no policy let the operator Job send anything, which cut
off the kill switch, reconciliation and evidence export in a cluster; `test_network_policies.py` now compares both sides.

## Verdicts per dispute question (D38)

*D38 (owner 2026-12-29). mandate-verify answers stated questions with settled, contradicted or cannot be
determined, beside its named checks.*

**Problem.** The named checks say whether the evidence is sound. They do not say which question of a
dispute it answers. A reader can take "evidence bundle verifies" for "the money moved", and can take a
failed check for "the user did not approve".

**Decision.** `tools/mandate-verify/verdicts.py` answers nine questions about a bundle (ten since D40), and one about two tree
heads in the consistency command. Each answer names the exact claim, its source and its limits. The
questions and their rules are in [contracts/evidence.md](../contracts/evidence.md).

1. *Settled means that the evidence proves the stated claim.* It does not mean that the external bank's
   ledger agrees.
2. *Only signed statements contradict.* Missing, altered or unverifiable evidence gives cannot be
   determined, and the check still fails. An unrecognized signed approval decision is not an express
   rejection; it leaves the approval question undetermined. A signed rejection also needs the
   binding and a non-reversed time interval before it can contradict approval at acceptance.
3. *Exit codes do not change.* 0 means that every check passed, whatever the answers are. A bundle that
   failed before still fails, with the same failures.
4. *Two questions are always shown and never answered:* whether the money moved at the bank, and whether
   the user understood the prompt. No evidence in the bundle can settle them.
5. *Not revoked* means not revoked in the authenticated log segment supplied, at `accepted_at`.
6. *No policy replay,* and no claim about which model ran. The model and prompt are shown as the
   orchestrator's claim.
7. *One bundle at a time.* Two different final receipts for one payment give cannot be determined, never
   the later one. Comparing bundles is out of scope.

The answers come from facts recorded where a check succeeded, not from the printed text or the failure
names. A question is settled only when every fact it needs is present, signed and bound to this payment.
Malformed amount and audit timestamps produce named failed checks and undetermined dependent answers,
not a traceback without an answer.

**Two rules that are stricter than the checks.**
- The caller's SPIFFE ID in the bundle is the bank's unsigned record. A mismatch with the certificate fails
  the check, but it does not contradict the delegation: nobody signed the other value.
- The log answers need a segment that reaches past acceptance: a last entry later than `accepted_at`, or a
  tree head signed at or after it. The checks allow 30 s for clocks, and inside that allowance the bundle
  verifies while the revocation and issuance questions stay undetermined. (Changed 2026-12-30: a head signed
  earlier than that used to pass the checks too; it now fails `audit_segment_short`, because a revocation
  logged between the head and acceptance could be missing. The trust authority signs a new head for every
  export, so a normal export is not affected.)

**Rejected.** Mapping failure names to verdicts: `certificate_invalid` covers both an unreadable chain and a
genuine certificate that forbids the payment. Failing the exit code on a contradicted answer: a genuine
receipt for a rejected payment is valid evidence. Hiding the two unanswerable questions: they prevent the
most likely misreading.

## MCP server (D39)

*D39 (owner 2026-12-30). Other agents may ask about a user's payments over MCP, through a separate service that cannot
pay. Paying over MCP stays out of scope until a separate review.*

**Problem.** Another agent that the user trusts cannot ask "was this bill paid?" without a custom integration. An agent
that cannot ask may pay the bill a second time.

**Source.** [MCP specification 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization),
read on 2026-12-30. A server must publish protected resource metadata (RFC 9728), accept only tokens issued for it, never pass
a client's token on, and check `Origin`. The protocol is stateless.

**Decision.**

1. *A fifth service*, `services/mcp-py`, with its own SPIFFE identity. Not a route on the orchestrator, which holds refresh
   tokens and can pay.
2. *Two tools*, `payment_status` and `list_recent_payments`. They return status and its meaning, amount, currency, payee name and
   times. No account number, receipt, reason or reference text: the reference comes from an email and could carry
   instructions to the calling agent.
3. *An unfinished payment and an outage both say "do not pay again"* (ADR D35). An outage is never "no such payment".
4. *Two scopes.* A client gets `payments:status`, which is good at this server only. The server exchanges it for
   `payments:read`, which only its own client holds. One scope for both would have given clients tokens for the bank agent.
5. *Two routes at the bank agent*, under `/v1/payment-status`, for the identities in `Bank:StatusReaderIds` (none by default)
   with that client and scope. A status reader is refused on every other route before its token is read, so a stolen agent
   token does not help it. Start-up refuses a reader that is also an agent or an operator.
6. *The user is the token's `sub`.* No tool takes a user id.
7. *Clients are registered by hand* in Keycloak and in `MANDATE_MCP_ALLOWED_CLIENTS`. The user consents at sign-in.
8. *The protocol is hand-written* (`protocol.py`): three methods, one message per request. Only version 2026-07-28 is served.

**Rejected.** Giving the server the orchestrator's identity or `payments:initiate`. A run certificate: it is not a run, and
certificates carry authority to act. Dynamic client registration.

**Limits.** A client the user has authorised sees that user's payments while its token lives (five minutes, renewed while the
session lasts). The kill switch does not stop reading; disabling the user or the client in Keycloak does. The payee name is the
registry's text and reaches the calling model. There is no rate limit of its own. Tried with the journey's own client, not
with a published MCP client.

## The external bank's signed answer (D40)

*D40 (owner 2026-12-30). When the external bank signs its answer about a payment, the bank agent verifies it, keeps
it and exports it, and mandate-verify checks it against keys that do not come from Mandate.*

**Problem.** The outcome in a receipt was the bank agent's word alone. The hostile-custodian demo showed that
whoever holds the receipt key can sign `failed` for a payment that was made.

**Source.** UK Open Banking Read/Write API v3.1.11, domestic VRPs: the POST is "Signed Request Signed Response", the
status query "Signed Response". A client *should* verify the signature; the specification does not say what to do when
it fails. Public pages, read on 2026-12-30. Not tried against a real bank.

**Decision.**

1. *Pinned keys.* `Bank:VrpResponseJwksFile` and `Bank:VrpResponseIssuer` hold the bank's response keys and issuer, put
   there by an operator. Nothing is fetched from an address in a response. Unusable keys stop start-up.
2. *A wrong signature is no answer.* So is a genuine answer about another payment, or one whose consent, amount, currency
   or payee account differs from what was instructed, after a send and on every status query. After a send the outcome is then unknown
   (ADR D35), never settled, rejected or "not processed".
3. *No signature:* the answer is used as before, but is no evidence. `Bank:VrpRequireSignedResponses=true` makes it no
   answer. A 4xx refusal without a signature is still accepted then, because it describes no payment.
4. *The final answer is stored with its signature, byte for byte,* and exported in evidence version 4. C2SP checkpoints,
   for which version 4 was reserved, take the next number.
5. *A new question, `bank_confirmed_paid`.* `bank_ledger_paid` stays unanswerable: a signed statement is not the ledger. A
   receipt that differs from the bank's signed status fails the check, and this question still gives the bank's
   statement: it exists to contradict a lying receipt, so it cannot depend on that receipt's status.

**Cost.** A version 4 bundle holds account numbers. It can be exported by an operator only (ADR D27).

**Limits.** The keeper can leave the answer out; the question then stays open. The bundle does not hold the
registry's account for a payee id: the check compares the masked account that the user approved, so without an approval
it only shows which account the bank says it paid. Whoever pins the wrong keys believes the wrong bank. If a bank
changes its keys before the file is updated, payments become unresolved, not failed.

A bank that rewrites the account number or its scheme in its answer leaves its payments unresolved; try its sandbox first.
A legacy payment without a saved creditor snapshot cannot prove which account was sent. A status poll does not borrow
today's registry account to fill that gap; its signed answer stays unusable until operator reconciliation.
A repeated genuine answer about the same payment is accepted: the signature time is not compared with a clock.
An unsigned answer is used without comparing its terms, as before.

**Rejected.** Binding the answer into the receipt: it would expose a dropped answer only when the attacker lacks the
receipt key, and it changes the receipt contract. Reading keys from the bank's site at run time: an address in a response,
or a changed page, would then decide what is believed.

**Not done.** RFC 3161 timestamps on tree heads, the other half of the design
([drafts/external-evidence.md](drafts/external-evidence.md)): the owner has to choose a timestamp authority.
