# Evidence bundle (dispute evidence for one payment)

A JSON document that lets anyone holding the trust bundle and three public JWKS files decide,
offline, whether a payment was authorised: by which agent certificates, with which approval, and
that the trust authority logged their issuance in its audit log (section 9 of `delegation.md`).
Exported by the bank agent (`GET /v1/payments/{id}/evidence?sub=`, the bank is the custodian beside
the money) to an operator only (ADR D27: operator mTLS peer, operator client, scope
`evidence:read`), with the audit segment from the trust authority
(`GET /v1/audit/proof?serial=&until=`); checked by `tools/mandate-verify`.

The bank exports version 2. Version 1 bundles (exported before ADR D26) still verify.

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

## Checks (all must pass; every failure is reported)

| Failure | Check |
|---|---|
| `bundle_malformed` | the document has the fields above with the right types, `version` 1 or 2 |
| `receipt_invalid` | ES256 signature against the bank agent JWKS, `typ` `mandate-receipt+jwt`, `iss`, `jti` equals `payment_id`, `status` one of settled, failed, rejected, unresolved; `resolved_by` is `operator` and comes with a non-empty `bank_reference`, neither appears without the other, and never on an unresolved receipt |
| `assertion_missing` | the receipt names an `approval_jti` but the bundle has no assertion |
| `assertion_invalid` | ES256 signature against the gateway JWKS, `typ` `mandate-approval+jwt`, `iss`, `aud` `bank-agent`, `decision` `approved`, `accepted_at` within `[iat - 30 s, exp + 30 s]` |
| `intent_mismatch` | the hash of `intent` (canonical-intent.md) equals the receipt's and the assertion's `intent_hash` |
| `sub_mismatch` | the intent subject, the receipt `sub`, the assertion `sub` and the certificates' `sub` are one user |
| `approval_mismatch` | the assertion `jti` equals the receipt `approval_jti` |
| `delegation_mismatch` | the receipt's `delegation_serial` is the payment certificate's serial and its `accepted_at` equals the bundle's |
| `certificate_invalid` | `delegation.md` section 6 (rules R1 to R11) at `accepted_at`, peer `peer_spiffe_id`, token sub the receipt `sub`, request `payments:initiate` for the intent's payee, currency and amount; revocation from the audit segment: a revoke entry before `accepted_at` by the serial of any certificate in the chain, by its `run_id`, `sub` or `workload` |
| `audit_chain_broken` | consecutive `seq`, each `prev_hash` equal to the previous `entry_hash`, each `entry_hash` recomputed (section 9) |
| `checkpoint_invalid` | ES256 signature against the trust authority JWKS, `typ` `mandate-checkpoint+jwt`, `iss`; version 1: `count` equal to the last `seq`, `head_hash` equal to the last `entry_hash`; version 2: a signed tree head (`tree_size` equal to `count`, `root_hash`) |
| `inclusion_invalid` | version 2: `inclusion.tree_size` equals the head's `tree_size`, `inclusion.leaf_index` equals the last `seq - 1`, and the path leads from that entry's leaf hash to `root_hash` (RFC 9162 2.1.3.2) |
| `audit_segment_short` | version 2: the last entry is later than `accepted_at + 60 s`, or it is the head (`seq` equals `tree_size`); otherwise an entry logged before acceptance (a revocation) could have been left out |
| `issuance_not_logged` | an `issue` or `renew` entry with outcome `ok` for the payment certificate's serial and for its parent's (a renewal issues a new run certificate, so after a long approval wait the parent's issuance is its `renew` entry) |

Notes (printed as `note`, not failures; ADR D35):

- receipt status `unresolved`: the authorisation can be verified, but the payment outcome is not
  determined. The bundle must not be read as proof that the money did or did not move. The final
  receipt, in a later export, replaces the interim one.
- `resolved_by`: the outcome is an operator's record of what the bank said, not the bank's own
  message.

What it does not prove: that the user read the approval prompt (only that their verified WhatsApp
number pressed Approve), that the bank's own ledger matches the receipt, or anything about entries
before the segment. Nor that the signed tree head is the one everyone else saw: that is what a
monitor checks, by keeping signed tree heads and verifying each new one against the last with
`GET /v1/audit/consistency` and `tools/mandate-verify/mandate_verify.py consistency`
(`consistency_invalid` when the newer log does not extend the older; `checkpoint_invalid` when a
head is not a valid signed tree head).
