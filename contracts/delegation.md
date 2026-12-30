# Delegation certificates (Agent Trust Layer)

Normative wire contract for agent certificates, the `Mandate-Delegation` header, verification,
problem types, the revocation list, audit checkpoints and the `io.mandate.trust.revoked.v1` event.
Background and rationale: ADRs D13 to D27 in docs/decisions.md; the outcome in docs/trust-layer/REPORT.md.
Where this file and the brief differ, this file wins (the differences are recorded in the ADRs).

Every implementation (Python reference `contracts/tools/delegation_ref.py`, Go `libs/go/delegation`
used by the trust authority and the gateway, C# `Mandate.Bank.Infrastructure.DelegationVerifier`)
is held to `contracts/testdata/delegation-vectors.json`.

## 1. Hierarchy

```text
Root CA            self-signed, CA true, offline in production
  Intermediate CA  CA true, pathLen 0, held by the trust authority (services/trust-go)
    agent cert     CA false; kind "run" or kind "payment"
```

- The X.509 path is always root, intermediate, agent certificate (depth 3). Every agent
  certificate, of either kind, is signed by the trust authority intermediate.
- Lineage (which run a payment sub-agent belongs to) is the signed claim `parent_serial`. The parent
  run certificate is presented next to the payment leaf as evidence. Lineage is structural:
  a payment certificate has exactly one parent of kind `run`; a run certificate has no parent.

## 2. Certificate profile

| Field | Rule |
|---|---|
| Version | v3 |
| Serial | 128 random bits, top bit cleared, non-zero. Written everywhere as lower-case hex without leading zeros (`serial_hex`). |
| Signature algorithm | `ecdsa-with-SHA256` (1.2.840.10045.4.3.2) only |
| Subject public key | EC P-256. For agent certificates it is the public key of the caller's current mTLS SVID at issuance (ADR D19); no agent ever holds a separate per-run key. |
| Issuer / Subject | Subject exactly `O=Mandate, OU=agent, CN=<serial_hex>` (three RDNs in that order, one attribute each, PrintableString or UTF8String; enforced by R2); issuer is the intermediate's subject |
| Validity | run: default 1800 s, cap 3600 s. payment: default 600 s, cap 900 s. `not_after` of a payment certificate <= its parent's `not_after`. |
| BasicConstraints | critical, CA false (agent certificates). Intermediate: critical, CA true, pathLen 0. |
| KeyUsage | critical, exactly digitalSignature (agent); critical, exactly keyCertSign and cRLSign (intermediate); both enforced by R2 |
| SubjectAltName | exactly one URI, the agent SPIFFE ID (section 3); no other name types |
| Claims extension | OID `2.25.319905057644264469046240087723214167632`, critical, value = OCTET STRING containing the UTF-8 claims JSON (section 4) |
| Other extensions | SubjectKeyIdentifier, AuthorityKeyIdentifier allowed (non-critical). Any other critical extension is rejected. |

## 3. SPIFFE IDs

Grammar (SPIFFE ID spec subset): `spiffe://` + trust domain `[a-z0-9.-]+` + one or more path
segments `/[A-Za-z0-9._-]+`, where a segment is never `.` or `..`; no trailing slash, no query, no
fragment, no percent-encoding, total length <= 2048.

| Kind | URI SAN |
|---|---|
| run | `<workload>/run/<run_id>`, for example `spiffe://mandate.internal/ns/mandate/sa/orchestrator/run/run_AbC...` |
| payment | `<parent run SAN>/pay/<n>`, `n` decimal 1 to 999 without leading zeros |

`run_id` matches `[A-Za-z0-9_-]{1,128}`.

## 4. Claims

UTF-8 JSON object, keys sorted, no insignificant whitespace (`separators=(",", ":")`), no floats,
no duplicate keys, no unknown keys. Strings are printable ASCII.

| Claim | Type | run | payment | Meaning |
|---|---|---|---|---|
| `v` | int | 1 | 1 | claims format version |
| `kind` | string | `run` | `payment` | |
| `sub` | string | yes | yes | user's Keycloak subject (from the access token at issuance) |
| `workload` | string | yes | yes | SPIFFE ID of the workload (mTLS peer at issuance) |
| `run_id` | string | yes | yes | orchestrator run id |
| `scopes` | array of string | yes | yes, exactly `["payments:initiate"]` | sorted, unique, non-empty; vocabulary of contracts/tokens.md |
| `currency` | string | iff `payments:initiate` in scopes | yes | ISO 4217, upper case, 3 letters |
| `max_amount_minor` | int | iff `payments:initiate` in scopes | yes | ceiling in minor units, 1 to 10^15 |
| `payee_id` | string | absent | yes | the one registry payee |
| `parent_serial` | string | absent | yes | `serial_hex` of the parent run certificate |
| `jti` | string | yes | yes | equals this certificate's `serial_hex` |

A run certificate that carries `payments:initiate` also carries the run's ceiling and currency.
They come from orchestrator configuration (`MANDATE_RUN_MAX_AMOUNT_MINOR`, `MANDATE_RUN_CURRENCY`),
never from model output, and are capped by the trust authority (ADR D16).

## 5. Transport: the `Mandate-Delegation` header

```text
Mandate-Delegation: ["<b64url(leaf DER)>","<b64url(parent DER)>","<b64url(intermediate DER)>"]
Mandate-Delegation: ["<b64url(leaf DER)>","<b64url(intermediate DER)>"]          (run leaf)
```

- A JSON array of strings, each the base64url (RFC 4648 section 5, no padding) of one DER
  certificate; no outer encoding (OVERRIDES 9c). Anything that is not a JSON array of strings is
  `malformed`.
- Fixed order: leaf, parent (payment leaf only), intermediate. The root is never sent.
- Limits: header value at most 8192 bytes, at most 3 entries, each entry at most 2048 bytes of DER.
  Anything larger is `malformed` without further parsing.
- Measured (TestHeaderSize, vectors): about 1.8 to 1.9 KB for a run chain and 3.0 to 3.2 KB for a
  payment chain, well inside the 8 KiB limit and common proxy header limits.
- Who checks it, for which scope: the bank agent (`payments:initiate`, `payees:read`) and the gateway
  (`mail:read` on the mail and Google connection routes, `approvals:request`, `notify:send`). Both bind
  the mTLS peer and the token `sub` and run the same rules with the same revocation cache behaviour
  (section 8). Rejection problem types: bank `policy_denied` with reasons `delegation_*`; gateway
  `delegation_missing`, `delegation_invalid`, `delegation_revoked`.

## 6. Verification

Inputs: header value, trust bundle (root plus current intermediates), `now`, revocation state,
the mTLS peer SPIFFE ID, the access token `sub`, and the request (required scope; for payments
`payee_id`, `currency`, `amount_minor`). Rules run in this order; the first failure returns its
reason and nothing after it runs.

| Rule | Checks | Reasons |
|---|---|---|
| R1 parse and structure | header within limits; 2 or 3 entries; each entry valid base64url and a parseable DER X.509 v3 certificate with no duplicate extension OIDs and strict DER extensions (no encoded DEFAULT such as critical FALSE or cA FALSE; the BasicConstraints, KeyUsage, SubjectAltName, SubjectKeyIdentifier and AuthorityKeyIdentifier values are each exactly one DER value; a pathLenConstraint only with cA TRUE); TBSCertificate.signature byte-identical to signatureAlgorithm; nothing after the signature and only [1], [2], [3] after the SubjectPublicKeyInfo; Names parse (SEQUENCE OF SET OF {OID, value}; T61, Printable, UTF8, BMP, IA5 and Numeric strings valid, other values kept as data); OIDs minimally encoded; no extension under the example arc 2.999; SubjectAltName names IA5, URIs syntactically valid, IP addresses 4 or 16 bytes; KeyUsage a strict BIT STRING; SKI an OCTET STRING; AKI fields [0], [1], [2] in order; a known key algorithm parses (an EC key is an uncompressed point on a supported named curve; unknown algorithms are left to R4); no two entries byte-identical; the last entry's encoded subject Name is byte-identical to the encoded issuer Name of every other entry (order check by names only, no cryptography; R2 compares Names the same way) | `malformed` |
| R2 path | the presented intermediate is byte-identical to an intermediate in the trust bundle; that intermediate is CA true, pathLen 0, issued by the bundle root, with KeyUsage present, critical, exactly keyCertSign and cRLSign; every agent certificate's issuer is that intermediate; every agent certificate has BasicConstraints present, critical, with CA false, KeyUsage present, critical, with only digitalSignature, and a subject of exactly three single-attribute RDNs O=`Mandate`, OU=`agent`, CN=`<serial_hex>` in that order, each a PrintableString or UTF8String | `untrusted_path` |
| R3 validity | every certificate (agent certificates and the intermediate) satisfies `not_before - 30 s <= now <= not_after + 30 s` | `not_yet_valid`, `expired` |
| R4 signatures | signature algorithm is ecdsa-with-SHA256 and the subject public key is EC P-256 on every agent certificate and the intermediate; each signature verifies under its issuer's key | `bad_signature` |
| R5 URI SAN | exactly one SubjectAltName URI on each agent certificate, matching section 3's grammar, and no other name types | `bad_san` |
| R6 claims extension | present exactly once, critical, valid claims JSON per section 4 (types, presence by kind, sorted canonical form, `v` = 1, `jti` = own serial); no other unknown critical extension | `bad_extension` |
| R7 kind and lineage | run leaf: no parent presented; SAN = `workload` + `/run/` + `run_id`. payment leaf: parent presented; parent kind `run`; parent SAN = parent `workload` + `/run/` + parent `run_id`; leaf `parent_serial` = parent serial; same `workload`, `sub`, `run_id`; leaf SAN = parent SAN + `/pay/<n>` | `lineage_invalid` |
| R8 narrowing | payment leaf against its parent: scopes subset of the parent's; `not_after` <= parent's; `max_amount_minor` <= parent's; `currency` equal to parent's | `scope_widening`, `ttl_exceeds_parent`, `ceiling_exceeds_parent`, `currency_mismatch_parent` |
| R9 revocation | the revocation state is fresh (section 8); no serial among leaf, parent and intermediate is revoked | `revocation_stale`, `revoked` |
| R10 binding | leaf `workload` equals the mTLS peer SPIFFE ID; leaf `sub` equals the access token `sub` | `peer_mismatch`, `sub_mismatch` |
| R11 authorization | the required scope is in the leaf's scopes; for payment endpoints the leaf is kind `payment`, `payee_id` and `currency` equal the request, `amount_minor` <= `max_amount_minor` | `scope_missing`, `kind_mismatch`, `payee_mismatch`, `currency_mismatch`, `amount_exceeds` |

Notes:
- Numbering. OVERRIDES item 5 lists ten rules; this contract keeps the same checks in the same order
  but splits the owner's rule 7 in two: R7 kind and lineage, R8 narrowing (so a mutation test can
  remove each separately). Owner rules 8, 9, 10 are R9, R10, R11 here.
- Duplicate extensions are rejected in R1 (RFC 5280 4.2 makes such a certificate malformed, and
  some X.509 libraries refuse to parse it), not in R6.
- A payment leaf presented without its parent passes R1 (two entries) and fails R7.
- R8's names are the narrowing refusals of the trust authority (section 7), so the verifier and
  the issuer report the same fact the same way.
- The bank agent runs R1 to R10 in its verifier and puts the result and the leaf claims in the OPA
  input; R11 for payments is decided in Rego (`policy/payments.rego`) beside the money, and mirrored
  in the C# policy mirror. The golden vectors check all eleven rules in every verifier.
- Vector `expected` values are the reason of the first rule, in this order, that the construction
  breaks.

## 7. Trust authority API (internal listener, SPIFFE mTLS)

Problem responses are RFC 9457 with `type` `https://errors.mandate.internal/<name>`.

| Method and path | Auth | Notes |
|---|---|---|
| `POST /v1/agents` | token aud `trust-authority`, scope `delegations:issue`; mTLS peer in the issuer list | body below; `Idempotency-Key` required |
| `POST /v1/agents/{serial}:renew` | same | run certificates only; new serial, same claims, fresh validity; `Idempotency-Key` required |
| `POST /v1/revocations` | scope `delegations:revoke` or `delegations:revoke_any` | `Idempotency-Key` required |
| `GET /v1/revocations` | mTLS allow-list only | signed revocation list (section 8) |
| `GET /v1/audit/checkpoint` | mTLS allow-list only | signed checkpoint (section 9) |
| `GET /v1/audit/proof?serial=` | mTLS allow-list only | audit segment from the first issuance (`issue` or `renew` entry, outcome `ok`) of the serials to the head, with a checkpoint over its last entry (`contracts/evidence.md`) |
| `GET /.well-known/trust-bundle.pem` | mTLS allow-list only | root and intermediates, PEM |
| `GET /.well-known/jwks.json` | mTLS allow-list only | keys signing revocation lists and checkpoints |

A payment certificate is issued only after the trust authority has checked the supplied parent
with the same verifier (rules R1 to R10, its own revocation state, the caller as peer and the
token sub as sub); any failure is `parent_invalid`.

Issue request (strict JSON, unknown fields rejected):

```json
{"kind": "run", "run_id": "run_...", "scopes": ["mail:read", "..."], "ttl_seconds": 1800,
 "currency": "INR", "max_amount_minor": 10000000}
{"kind": "payment", "parent": "<b64url DER of the run cert>", "scopes": ["payments:initiate"],
 "payee_id": "pye_...", "currency": "INR", "max_amount_minor": 245000, "ttl_seconds": 600}
```

`sub` comes from the access token, `workload` from the mTLS peer, never from the body. Response
`201` (`200` on an idempotent replay): `{"serial": "...", "kind": "...", "not_after": "<RFC 3339>",
"certificate": "<b64url DER>", "header": "<Mandate-Delegation value>"}`.

Refusals (HTTP 422 unless noted). One list, used by every test and vector:

| Problem type | Kind | Refused when |
|---|---|---|
| `scope_widening` | narrowing | the child asks for a scope its parent lacks |
| `ttl_exceeds_parent` | narrowing | the child's `not_after` would be later than its parent's |
| `ceiling_exceeds_parent` | narrowing | the child's ceiling is above its parent's |
| `currency_mismatch_parent` | narrowing | the child's currency differs from its parent's |
| `scope_not_allowed` | policy | a scope is outside the calling workload's allow-list |
| `ttl_exceeds_cap` | policy | the requested TTL is above the cap for its kind |
| `ceiling_exceeds_cap` | policy | the ceiling is above the cap for its currency |
| `currency_not_allowed` | policy | the currency is not allowed |
| `parent_invalid` | lineage | the parent fails verification R1 to R8, or is revoked, or belongs to another workload or sub (ADR D18) |
| `principal_blocked` | kill switch | the sub or workload is blocked by an operator revocation (ADR D18) |
| `renew_not_permitted` | renewal | the certificate to renew is unknown, not kind run, revoked, expired, or issued to another workload or sub (403) |
| `revoke_not_permitted` | revocation | the caller lacks the authority for this revocation (403, section 7 below) |
| `invalid_request` | shape | missing or malformed fields, wrong kind/claim combination (400) |
| `idempotency_key_reused` | idempotency | same key, different body fingerprint |
| `rate_limited` | rate | per workload or per sub limit (429) |

Revocation request: `{"by": "serial" | "run_id" | "sub" | "workload", "value": "...",
"reason": "<free text <= 200>", "block_until": "<RFC 3339>"}`. `block_until` is allowed only with
`by` = `sub` or `workload` and is at most 24 h ahead. Revoking by `sub` or `workload` always blocks
new issuance for it (`principal_blocked`): until `block_until`, or for 24 h when it is omitted
(OVERRIDES 9a); revoke again to extend. Authority (ADR D17):

- `delegations:revoke`: `by` serial or run_id only, and every targeted certificate's `workload`
  claim must equal the caller's mTLS SPIFFE ID; otherwise 403 `revoke_not_permitted`.
- `delegations:revoke_any`: any `by`; the caller must also be in the operator SPIFFE ID list.
- Revoking a run certificate revokes its payment certificates (subtree via `parent_serial`).
  Revoking by run_id, sub or workload revokes every unexpired certificate that matches.

## 8. Revocation list

`GET /v1/revocations` returns `application/jwt`: a JWS compact, ES256, header
`{"alg":"ES256","typ":"mandate-revocations+jwt","kid":"<key id>"}`, payload:

```json
{"iss": "https://trust-authority.mandate.internal", "number": 42, "issued_at": 1762500000,
 "serials": ["1f3a...", "..."]}
```

- `number` increases by one for every revocation that adds serials; `issued_at` is refreshed by re-signing
  at least every 5 seconds even without a change. `serials` is sorted and holds only revoked
  certificates that have not yet expired (+ 30 s): a serial leaves the list without a change of
  `number`. A verifier therefore treats a list with the number it already holds as a freshness refresh
  that can only add serials, and replaces its set only with a higher number.
- `ETag` is the SHA-256 of the JWS; a matching `If-None-Match` gets 304.
- Verifiers refresh at most every 10 s (configurable). The list is fresh when
  `now - issued_at <= max_staleness` (default 30 s) and `issued_at - now <= 30 s` (a list from the
  future is not fresh). A verifier with no fresh list fails closed with
  `revocation_stale`. A list with a lower `number` than one already seen is ignored, and so is a list
  whose `iss` differs from the configured trust issuer or whose `issued_at` is in the future.
- Serials from `io.mandate.trust.revoked.v1` events are added immediately and kept until a signed
  list with a `number` >= the event's `list_number` has been seen. Events can only add revocations.

## 9. Audit log and checkpoint

Every decision (issue, deny, renew, revoke, block) appends one row:
`seq, at, action, outcome, workload, client_id, sub, run_id, serial, detail, prev_hash, entry_hash`.
`entry_hash = SHA-256(prev_hash_bytes || canonical JSON of the row without the hash fields)`, the
first row's `prev_hash` is 32 zero bytes. The checkpoint is a JWS compact, ES256, typ
`mandate-checkpoint+jwt`, payload `{"iss": ..., "head_hash": "<b64url>", "count": n, "at": unix}`,
signed over the current head when `GET /v1/audit/checkpoint` is called (cached for at most 5 s).

Merkle tree (ADR D26, RFC 6962 section 2.1 and RFC 9162 section 2.1). The same entries are the
leaves of an append-only Merkle tree; leaf index = `seq - 1`.

- leaf hash = `SHA-256(0x00 || entry_hash)`; interior node = `SHA-256(0x01 || left || right)`;
- a tree of `n > 1` leaves splits at `k`, the largest power of two below `n`: root =
  node(root of leaves `[0, k)`, root of leaves `[k, n)`); the empty tree's root is `SHA-256("")`;
- every checkpoint is also a signed tree head: its payload adds `tree_size` (equal to `count`) and
  `root_hash` (b64url), the root of the first `tree_size` entries;
- `GET /v1/audit/inclusion?seq=&tree_size=` (mTLS allow-list) answers `{entry, leaf_index,
  tree_size, path}`: the audit path of RFC 9162 2.1.3 for that entry in the tree of that size;
- `GET /v1/audit/consistency?first=&second=` (mTLS allow-list) answers `{first, second, proof}`:
  the consistency proof of RFC 9162 2.1.4 that the tree of size `first` is a prefix of the tree of
  size `second`. A monitor keeping signed tree heads checks every new one against the last it
  holds; a log that rewrote any entry cannot produce a proof that verifies.
- A caller listed in `MONITOR_IDS` may use the checkpoint and consistency routes only; every other
  route answers `403 monitor_read_only` (ADR D37).
- Sizes are positive, `seq <= tree_size`, `first <= second`, and none above the current size
  (`400 invalid_request` otherwise). Proof hashes are b64url.

Because the leaf input is `entry_hash`, which commits to every earlier entry through `prev_hash`,
an entry proven included also proves the chain segment behind it; that is what evidence bundles
version 2 rely on (`contracts/evidence.md`). Test vectors: `contracts/testdata/merkle-vectors.json`
(`contracts/tools/gen_merkle_vectors.py`, written from the RFC definitions; it also pins the RFC 6962
eight-leaf reference root).

## 10. Event `io.mandate.trust.revoked.v1`

Consumers read it from the JetStream stream `MANDATE` with an ordered consumer (not a core subscription), so
events published while a consumer was disconnected are delivered when it reconnects; the signed list stays
authoritative. NATS subject `mandate.trust.revoked`, producer trust-authority (source
`//trust-authority.mandate.internal`), consumers bank-agent and gateway. Data schema
`contracts/events/trust.revoked.v1.schema.json`:

```json
{"revocation_id": "rev_...", "by": "run_id", "value": "run_...", "serials": ["..."],
 "list_number": 43, "revoked_at": "<RFC 3339>"}
```

## 11. Configuration names (consumers)

| Variable | Meaning |
|---|---|
| `DELEGATION_MODE` | `off`, `observe`, `enforce`. The only source of the mode; outside development and test it must be set, and `off` is refused. |
| `DELEGATION_TRUST_BUNDLE_FILE` | PEM bundle: root and intermediates |
| `DELEGATION_REVOCATION_URL` | `https://<trust authority>/v1/revocations` |
| `DELEGATION_JWKS_FILE` or `DELEGATION_JWKS_URL` | keys for the revocation list |
| `DELEGATION_REFRESH_SECONDS` / `DELEGATION_MAX_STALENESS_SECONDS` | 10 / 30 |
| `DELEGATION_TRUST_ISSUER` | the `iss` every revocation list must carry; default `https://trust-authority.mandate.internal`, must equal the trust authority's `LIST_ISSUER` |
