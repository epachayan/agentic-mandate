# Evidence bundle (dispute evidence for one payment)

A JSON document that lets anyone holding the trust bundle and three public JWKS files decide,
offline, whether a payment was authorised: by which agent certificates, with which approval, and
that the trust authority logged their issuance in its audit log (section 9 of `delegation.md`).
Exported by the bank agent (`GET /v1/payments/{id}/evidence?sub=`, the bank is the custodian beside
the money) to an operator only (ADR D27: operator mTLS peer, operator client, scope
`evidence:read`), with the audit segment from the trust authority
(`GET /v1/audit/proof?serial=&until=`); checked by `tools/mandate-verify`.

New payments export version 4 when the external bank signed its final answer and the bank agent verified
it, otherwise version 3. Legacy payments without an acceptance record export version 2;
versions 1 and 2 still verify. A receipt with decision-evidence claims requires version 3 or 4.

## Format (version 1)

```json
{
  "version": 1,
  "payment_id": "pay_...",
  "intent": {"amount": "2450.00", "currency": "INR", "mandate_id": "...", "payee_id": "...",
             "reference": "...", "subject": "<user sub>"},
  "accepted_at": 1762500050,
  "peer_spiffe_id": "spiffe://mandate.internal/ns/mandate/sa/orchestrator",
  "delegation": "<the Mandate-Delegation value the bank verified for this payment>",
  "approval_assertion": "<JWS, contracts/tokens.md section 2>" ,
  "receipt": "<JWS, contracts/tokens.md section 3>",
  "audit": {
    "entries": [{"seq": 41, "at": "2026-11-07T10:00:01.123456Z", "action": "issue", "outcome": "ok",
                 "workload": "...", "client_id": "...", "sub": "...", "run_id": "...", "serial": "...",
                 "detail": {"kind": "run", "...": "..."}, "prev_hash": "<b64url>", "entry_hash": "<b64url>"}],
    "checkpoint": "<JWS typ mandate-checkpoint+jwt over the head>"
  }
}
```

- `approval_assertion` is `null` when the payment needed no approval (the receipt then has no
  `approval_jti`).
- `audit.entries` is a contiguous run of the log: from the earliest issuance entry of the
  delegation's run and payment certificates up to the entry the checkpoint signs (`count`). Each
  entry carries its `prev_hash`, so the run can start anywhere in the log.
- `accepted_at` is when the bank verified the delegation and accepted the payment; the receipt signs
  it (`accepted_at`), together with the payment certificate's serial (`delegation_serial`).

## Format (version 2)

As version 1, with `"version": 2` and `audit` extended:

```json
"audit": {
  "entries": [ ... as version 1 ... ],
  "checkpoint": "<JWS typ mandate-checkpoint+jwt: a signed tree head, payload adds tree_size and root_hash>",
  "inclusion": {"leaf_index": 44, "tree_size": 1207, "path": ["<b64url>", "..."]}
}
```

- `audit.entries` runs from the earliest issuance entry of the delegation's certificates through
  the first entry later than `accepted_at + 60 s`, or to the head of the log when there is none yet
  (`GET /v1/audit/proof?until=<accepted_at>`). It no longer grows with the log after the payment.
- `audit.checkpoint` is the current signed tree head; `audit.inclusion` is the RFC 9162 audit path
  of the last entry (leaf index `seq - 1`) in that tree. Because a leaf is `SHA-256(0x00 ||
  entry_hash)` and `entry_hash` chains through `prev_hash`, the path proves the whole segment.

## Format (version 3, ADR D36)

Version 3 keeps version 2's audit segment, signed tree head and inclusion proof. It adds
`decision_evidence`, an immutable acceptance object with exactly these members:

`version` (1), `payment_id`, `subject`, `intent_hash`, `accepted_at`, `query_path`
(`v1/data/mandate/payments/decision`), `policy_hash`, `inventory`, `provenance`, `decision_id`
(string or null), `input`, `input_hash`, `evaluated_at`, `decision`, `commit_checks`, and
`extraction_claim`. The signed receipt adds `decision_evidence_version: 1` and
`decision_evidence_hash`, which is unpadded base64url SHA-256 of RFC 8785 JCS over that object. Numbers are
integers from -(2^53 - 1) to 2^53 - 1; shared vectors: `contracts/testdata/decision-canonical-vectors.json`.
Every new submit acceptance keeps these bytes for the evidence lifetime; replay and all later
receipt statuses reuse them.

The inventory is sorted by ASCII path and initially holds `data.json` and `payments.rego`, each
with `sha256` over exact bundle bytes. `policy_hash` is the same digest convention over JCS of
the inventory. `provenance` is from the decision's own OPA response: version `1.10.1`, exactly
one named bundle `mandate`, with revision equal to `policy_hash`. The bank pins the inventory,
revision and engine version. These are the bank and OPA's reports, not remote attestation.

`input` is the canonical snake_case object actually sent to OPA; its own digest is `input_hash`.
It includes actor, subject, scopes, intent, registry payee state, mandate state, approval flags,
evaluation time and optional verified delegation. It excludes email text, raw prompts, tokens,
bank credentials and the extraction claim. `decision` contains `allow: true`, the approval flag
and ordered reasons. `commit_checks` separately records accepted=true and the mandate values and
spent amount rechecked under the acceptance lock. The earlier OPA input is not asserted to be
that locked snapshot.

`extraction_claim` is either `{source: "orchestrator_claim", availability: "supplied",
configured_model, reported_model, provider_request_id, prompt_hash}` (nullable provider values),
or `{source: "orchestrator_claim", availability: "unavailable", reason}` where reason is
`not_supplied` or `legacy_checkpoint`. It records the orchestrator's claim, not proof of the
provider or of what the user read. The prompt descriptor is archived with the orchestrator
release. No policy replay is required to verify version 3 integrity.

## Format (version 4, ADR D40)

As version 3, with `"version": 4` and the external bank's own answer about the payment:

```json
"bank_response": {"body": "<the response body, exactly as received>", "signature": "<x-jws-signature: header..signature>"}
```

It is the final answer (`Data.Status` completed or `Rejected`) that the bank agent acted on, kept only after its
signature verified and its references, consent, amount, currency and payee account matched the payment. The format is the UK Open Banking Read/Write API v3.1 message signature: a detached JWS,
`PS256`, over the exact body, whose `crit` names exactly `http://openbanking.org.uk/iat`, `.../iss` and `.../tan`.

- The bank's public keys and issuer must come from the bank or its directory, **not from Mandate**
  (`--aspsp-jwks`, `--aspsp-iss`). Without them the bundle can still verify, with a note, and
  `bank_confirmed_paid` cannot be determined.
- The body holds account numbers of the payer and the payee. Removing them would break the signature. The export is
  operator only (ADR D27); treat a version 4 bundle as bank data when passing it on.
- `bank_response` with a lower version, or version 4 without it, is `bundle_malformed`.
- The receipt does not name the answer, so a keeper can leave it out and export version 3. The question
  `bank_confirmed_paid` then stays open; it never turns into a wrong answer.

## Checks (all must pass; every failure is reported)

| Failure | Check |
|---|---|
| `bundle_malformed` | the document has the fields above with the right types, `version` 1 to 4, valid Unicode text, and an amount readable as minor units |
| `decision_evidence_missing` | versions 3 and 4: the bundle lacks its object, a required member of it, or either signed receipt claim |
| `decision_evidence_mismatch` | version downgrade of a new receipt; a value of the wrong type; wrong canonical digest, inventory, provenance, identity, input, accepting decision, commit check or extraction-claim shape |
| `receipt_invalid` | ES256 signature against the bank agent JWKS, `typ` `mandate-receipt+jwt`, `iss`, `jti` equals `payment_id`, `status` one of settled, failed, rejected, unresolved; `resolved_by` is `operator` and comes with a non-empty `bank_reference`, neither appears without the other, and never on an unresolved receipt |
| `assertion_missing` | the receipt names an `approval_jti` but the bundle has no assertion |
| `assertion_invalid` | ES256 signature against the gateway JWKS, `typ` `mandate-approval+jwt`, `iss`, `aud` `bank-agent`, `decision` `approved`, `accepted_at` within `[iat - 30 s, exp + 30 s]` |
| `bank_response_invalid` | version 4, when the bank's keys are given: the signature as above by one of those keys (RSA, 2048 bits or more), `iss` as given, `tan` `openbanking.org.uk`; a body with `Data` and no duplicate members; a final `Status` |
| `bank_response_mismatch` | version 4, when the bank's keys are given: `EndToEndIdentification` and `DomesticVRPId` equal the receipt's `end_to_end_id` and `bank_payment_id`; `ConsentId`, amount and currency equal the intent's; the payee's account, masked, equals the one in the approval's `display`, if there is an approval; the receipt's `status` is `settled` for a completed payment and `rejected` for a rejected one |
| `intent_mismatch` | the hash of `intent` (canonical-intent.md) equals the receipt's and the assertion's `intent_hash` |
| `sub_mismatch` | the intent subject, the receipt `sub`, the assertion `sub` and the certificates' `sub` are one user |
| `approval_mismatch` | the assertion `jti` equals the receipt `approval_jti` |
| `delegation_mismatch` | the receipt's `delegation_serial` is the payment certificate's serial and its `accepted_at` equals the bundle's |
| `certificate_invalid` | `delegation.md` section 6 (rules R1 to R11) at `accepted_at`, peer `peer_spiffe_id`, token sub the receipt `sub`, request `payments:initiate` for the intent's payee, currency and amount; revocation from the audit segment: a revoke entry before `accepted_at` by the serial of any certificate in the chain, by its `run_id`, `sub` or `workload`; a revoke time that cannot be read prevents this check |
| `audit_chain_broken` | consecutive `seq`, each `prev_hash` equal to the previous `entry_hash`, each `entry_hash` recomputed (section 9) |
| `checkpoint_invalid` | ES256 signature against the trust authority JWKS, `typ` `mandate-checkpoint+jwt`, `iss`; version 1: `count` equal to the last `seq`, `head_hash` equal to the last `entry_hash`; from version 2: a signed tree head (`tree_size` equal to `count`, `root_hash`) |
| `inclusion_invalid` | from version 2: `inclusion.tree_size` equals the head's `tree_size`, `inclusion.leaf_index` equals the last `seq - 1`, and the path leads from that entry's leaf hash to `root_hash` (RFC 9162 2.1.3.2) |
| `audit_segment_short` | from version 2: the last entry has a readable time and is later than `accepted_at + 60 s`, or it is the head (`seq` equals `tree_size`) and that head was not signed more than 30 s before `accepted_at`; otherwise an entry logged before acceptance (a revocation) could have been left out |
| `issuance_not_logged` | an `issue` or `renew` entry with outcome `ok` for the payment certificate's serial and for its parent's (a renewal issues a new run certificate, so after a long approval wait the parent's issuance is its `renew` entry) |

Notes (printed as `note`, not failures; ADR D35):

- receipt status `unresolved`: the authorisation can be verified, but the payment outcome is not
  determined. The bundle must not be read as proof that the money did or did not move. The final
  receipt, in a later export, replaces the interim one.
- `resolved_by`: the outcome is an operator's record of what the bank said, not the bank's own
  message.

## Questions and answers (ADR D38)

After the checks, `tools/mandate-verify` answers these questions. *Settled*: every fact the claim needs is
present, signed and bound to this payment. *Contradicted*: a signed statement bound to this payment says the
opposite. *Cannot be determined*: anything else, including missing, altered or unverifiable evidence. "Bound"
means that the receipt is valid and its `jti`, `intent_hash`, `sub`, `accepted_at` and `delegation_serial` equal
the bundle's. The answers never change the exit code: 0 means that every check above passed.

| Question | Settled | Contradicted |
|---|---|---|
| `records_bound`: the signed records are about this payment, intent, user, acceptance time and delegation | receipt, approval (if the receipt names one), delegation and decision record (from version 3) are authentic and agree | a signed value differs from the bundle's or from another signed value |
| `gateway_approval`: the approval in the bundle is the gateway's valid approval of exactly this payment | signed, `approved`, valid at `accepted_at`, same intent, user and approval id as the receipt | a gateway statement bound to this payment with a valid time interval expressly says `rejected`, or an approval for another intent, user, id or time; an unrecognized decision, missing field or reversed time interval leaves the answer open |
| `delegated_authority`: the delegation allowed this payment at acceptance | rules R1 to R11 pass and both issuances are logged in a segment that reaches acceptance | a genuine chain refuses it: validity time, narrowing, revocation, user, scope, payee, currency or amount |
| `unrevoked_at_acceptance`: the supplied log segment holds no revocation of it at or before acceptance | the authentic segment starts with both issuances, reaches acceptance and has none | it has one |
| `issuance_in_history`: the supplied segment records both issuances | both entries are there | the authentic segment reaches acceptance and lacks one |
| `decision_record`: the bank's signed record is a complete, consistent account of the accepting decision | from version 3, and every check on the record passes | the record matches the receipt's digest, but does not accept this payment or is inconsistent |
| `recorded_paid`: the bank agent's receipt records this payment as paid | receipt status `settled`; `stated_by` says whether an operator recorded it | receipt status `failed` or `rejected` |
| `bank_confirmed_paid`: the external bank signed that this payment, by its references, amount and currency, was completed | version 4, the bank's signature verifies, its references and terms match this payment, and the status is completed. The receipt's own `status` does not count: this is the bank's statement, and a receipt that says otherwise fails with `bank_response_mismatch` and leaves this answer as it is | the same, and the status is `Rejected` |
| `bank_ledger_paid`: the money moved at the external bank | never | never |
| `user_understood`: the user read and understood the amount and the payee | never | never |
| `retained_history_extends` (consistency command): the newer log contains the whole older one | the consistency proof verifies | two signed heads of one size have different roots |

A segment *reaches acceptance* if its last entry is later than `accepted_at`, or if it ends at a head signed
at or after it. A caller identity that differs from the certificate's leaves the delegation undetermined,
because the bundle's `peer_spiffe_id` is not signed.

`--format json` prints one document: `report_version` 1, `bundle_version`, `payment_id`, `accepted_at` (null if
the bundle is malformed), `verification` (`valid`, `passed`, `notes`, `failures` with `type` and `detail`) and
`questions` (`id`, `claim`, `verdict`, `reasons`, `source`, `evidence`, `limits`, `details`). The consistency command
prints `report_version`, `verification` and `questions`. Verdicts are `settled`, `contradicted` and
`cannot_be_determined`. A reader must look at `verification.valid` first.

What it does not prove: that the user read the approval prompt (only that their verified WhatsApp
number pressed Approve), that the bank's own ledger matches the receipt or its signed answer, or anything about entries
before the segment. Nor that the signed tree head is the one everyone else saw: that is what a
monitor checks, by keeping signed tree heads and verifying each new one against the last with
`GET /v1/audit/consistency` and `tools/mandate-verify/mandate_verify.py consistency`
(`consistency_invalid` when the newer log does not extend the older; `checkpoint_invalid` when a
head is not a valid signed tree head).
