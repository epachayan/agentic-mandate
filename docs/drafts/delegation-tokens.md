# Draft: RFC 8693 actor claims and X.509 delegation

Read on 2026-12-29 against `work/mandate-tasks` at `8951e74`. This is a comparison,
not an accepted ADR or an implementation plan. Recommendation: retain the current
X.509 delegation for now, alongside the existing OAuth token exchange.

The official source is [RFC 8693, OAuth 2.0 Token Exchange, January
2020](https://www.rfc-editor.org/rfc/rfc8693.html), read on that date. Repository
references below describe the integration baseline. Task 1 and the monitor remain
on separate branches; D36 is accepted design awaiting implementation.

## Two layers already exist

Mandate already uses RFC 8693 in [TokenService.user_token](../../services/orchestrator-py/src/mandate_orchestrator/security/tokens.py).
It refreshes the linked user's token, then requests one audience and the next
call's scopes, authenticating the client separately. Its exchange request has
`subject_token` but no `actor_token`. Nothing in this path requests a run/payment
lineage or defines handling for nested `act`. The current resource-server
[token contract](../../contracts/tokens.md#1-user-delegated-access-tokens-keycloak-rfc-9068-jwt-profile)
checks `azp`, `sub`, audience and scopes; it does not use `act` as payment authority.

The separate [delegation contract](../../contracts/delegation.md), ADRs D13-D27
in [decisions.md](../decisions.md), adds a run certificate and a payment
certificate. Both are signed by the trust authority's intermediate. The run is
not a certificate authority: a signed `parent_serial` links the payment to its
run, and the parent is presented as evidence. Replacing only the header with an
ordinary Keycloak access token would remove this second layer's properties.

## The RFC's boundary

RFC 8693 defines exchange, leaving token formats, trust and proof of possession
to profiles ([section 1](https://www.rfc-editor.org/rfc/rfc8693.html#section-1)).
Delegation distinguishes actor from subject
([1.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-1.1)). Requests identify
subject and optional actor tokens; target and scope are requests
([2.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1),
[2.1.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1.1)).

`act` identifies the current actor; nested actors are informational. Authorization
uses top-level claims and the current actor, not nested history or nested expiry
([4.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1)). `scope` carries
scopes; `client_id` identifies the requesting client; `may_act` identifies an
eligible actor, not an already executed delegation
([4.2](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.2),
[4.3](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.3),
[4.4](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.4)).

Exchange does not generally couple input/output revocation
([2.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1)). Issued access tokens
need not be JWTs ([3](https://www.rfc-editor.org/rfc/rfc8693.html#section-3)).
Bearer usage requires no additional possession proof
([2.2.1](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.2.1)). Therefore,
Mandate needs a separately specified token profile to preserve its guarantees.

## Property comparison

The final column is engineering judgement: conditions I would require before
replacing the existing delegation layer. These are not properties conferred by
adding an `act` field, and no such profile is implemented here.

| Property | Current X.509 delegation | RFC section to build on | What a replacement would need |
|---|---|---|---|
| Scope and lifetime narrowing | D15/D16; R8 requires child scopes to be a subset and expiry no later than the run's. Trust issuance applies workload allow-lists and kind-specific TTL caps; the graph's fixed table supplies scopes. | [2.1 scope request](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1), [4.1 actor](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1), [4.2 scopes](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.2) | The issuer must validate the live parent and enforce subset/expiry checks before signing top-level child authority. Keep model output outside these decisions. Do not implement attenuation by reading constraints from nested `act`. |
| Amount, currency and payee | D16; run ceiling comes from configuration, capped by the trust authority. R8 narrows ceiling and preserves currency; R11 binds a payment to the registry payee and request amount/currency, beside the money in OPA. | [1 profile boundary](https://www.rfc-editor.org/rfc/rfc8693.html#section-1), [4 claims](https://www.rfc-editor.org/rfc/rfc8693.html#section-4) | Define versioned top-level payment claims, exact integer minor units, caps, required/forbidden fields and equality/ceiling rules. Keep the existing registry, approval and locked mandate checks. No amount limit should be inferred from a scope name or actor identity. |
| Lineage and identity | D13/D19; R7 links signed parent serial, subject, run and workload; R10 binds workload to mTLS peer and subject to OAuth token. Run and payment are logical agents in the same workload. | [1.1 delegation](https://www.rfc-editor.org/rfc/rfc8693.html#section-1.1), [4.1 actor history](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1), [4.4 eligible actor](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.4) | Define stable token/run/parent identifiers and actor-to-SPIFFE mapping. An issuer must attest validated lineage. Retain the separately signed parent for audit if equivalent evidence is required; do not equate an identity history with independently signed parent authorization. |
| Revocation and renewal | D17/D18/D23; signed numbered lists, ancestor revocation, run/sub/workload targeting, principal blocks and fail-closed 30 s list staleness. Renewal issues a fresh serial without revoking the old one. | [2.1 token linkage](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1) | Preserve identifiers, subtree rules, issuance/block atomicity, anti-rollback cache and freshness bound, or specify an equally strong replacement. An OAuth token revocation endpoint alone would not document this behavior. Preserve the durable Keycloak user-disable procedure. |
| Offline verification | R1-R11 verify the presented delegation locally using the pinned root/intermediate and a fresh signed revocation state. At request time, revocation freshness still depends on updates. | [3 token representation](https://www.rfc-editor.org/rfc/rfc8693.html#section-3), [1 trust profile](https://www.rfc-editor.org/rfc/rfc8693.html#section-1) | Choose signed self-contained tokens if offline verification remains a requirement. Specify issuer keys, algorithm/type allow-lists, audience, version, key retention and failure rules. An opaque-token/introspection design trades this property for an online dependency. |
| Dispute evidence | D25-D27; receipt binds payment certificate serial and acceptance time. Operator-only bundles retain delegation, approval, receipt and issuance/revocation audit proof, including a Merkle inclusion proof in v2. | [1 protocol scope](https://www.rfc-editor.org/rfc/rfc8693.html#section-1), [4.1 history](https://www.rfc-editor.org/rfc/rfc8693.html#section-4.1) | Log issuance/renewal/refusal/revocation, retain exact signed tokens and parent linkage, and bind the accepted token identifier or digest into the receipt. Continue checking evidence at acceptance time with historical keys, not an expired token's current validity. Actor history alone would not replace the signed audit proof. |
| Proof of possession | D19 binds workload identity to mTLS; there is no per-run private key or per-run possession check. A holder of the shared orchestrator SVID can reuse a copied live delegation. | [1 profile boundary](https://www.rfc-editor.org/rfc/rfc8693.html#section-1), [2.2.1 token usage](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.2.1), [5 security](https://www.rfc-editor.org/rfc/rfc8693.html#section-5) | At minimum preserve current mTLS peer binding. Treat per-run keys and their demonstrated possession as separate design work with key lifecycle and replay tests; a signed actor name or client authentication to the token endpoint does not meet that goal. |
| Issuer compromise boundary | D3/D13/D21; Keycloak supplies user access tokens while the trust authority holds only its own trust keys. The trust authority cannot approve or pay; the bank remains trusted computing base. | [1 trust profile](https://www.rfc-editor.org/rfc/rfc8693.html#section-1), [2.1 client authentication](https://www.rfc-editor.org/rfc/rfc8693.html#section-2.1) | Choose which service signs the new delegation and which keys it holds. Preserve separation from approval, receipt and Open Banking keys. Moving delegation issuance into Keycloak changes the trust boundary and operational ownership; do not make that change implicitly through a mapper. |

## What migration would cost

This is a cost assessment, not authorization to begin migration. D13 chose PKI
operations at the cost of a custom claims extension and strict DER parsing. A
token profile could reduce that parsing work and the OID shim, but would retain
Mandate-specific money, parent, revocation and evidence rules. It would also add
issuer configuration, token-version dispatch and key-retention work.

1. Specify the profile and trust owner before coding: identifiers, top-level
   authority, actor identities, parent validation, expiry, revocation, signed
   artifact type, audience and request binding. Preserve one-audience exchanges.
   Keep the fixed graph mapping and the bank's policy interface independent of
   any model-supplied metadata. Prototype the chosen authorization server in a
   fake-account environment; current Keycloak configuration does not establish
   support for the proposed lineage or monetary rules.
2. Extend all three delegation verifiers together: the Python reference in
   [contracts/tools](../../contracts/tools), the shared Go implementation in
   [libs/go/delegation](../../libs/go/delegation), and the bank's
   [Infrastructure/Delegation](../../services/bank-agent-cs/src/Mandate.Bank.Infrastructure/Delegation).
   The gateway and trust authority share Go (D28); there are three independent
   languages, not a fourth independent gateway verifier. Preserve the existing
   certificate implementation while legacy evidence needs it.
3. Add golden vectors for the new representation and equivalent semantic cases:
   changed subject/peer, wrong actor/issuer/audience, unknown versions, duplicate
   claims, parent mismatch, scope/TTL/ceiling widening, currency/payee mismatch,
   stale/replayed revocation state and revoked ancestors. Include exact integer
   boundaries, oversized tokens and ambiguous format selection. Add a negative
   test and a removed-rule mutation for each new check. Extend
   [delegation_diff.py](../../contracts/tools/delegation_diff.py) across the formats
   and require zero disagreements; preserve existing certificate-vector results.
4. Update issuance, clients, bank/gateway enforcement, deployment, contracts and
   audit/export tools together. Assign an explicit format/version and a bounded
   rollout policy. A rejected token must not fall back to a weaker format or
   permissive mode. Test concurrent issuance/revocation, idempotent retries,
   renewal, restarts and mixed-version deployments. Preserve the original
   accepted authority on replay rather than issuing new payment authority.
5. Version evidence and receipt bindings without re-signing history. Keep v1/v2
   bundles verifiable; coordinate with accepted D36's evidence v3 and planned
   C2SP v4 instead of taking their versions. Preserve separate gateway approval
   evidence and bank outcome statements. Retaining tokens in evidence also
   requires an explicit privacy, export and key-retention review; the subject,
   actor and payee records remain sensitive even after expiry.

The existing [evidence contract](../../contracts/evidence.md) cannot independently
prove what the user read, the provider's model execution, the bank's ledger, or
that everyone saw the same log view. Re-encoding authority would not supply
those missing observations. D36 is decision-recording design, not an implemented
property of either alternative. Settlement/idempotency-window issues remain
separate from authority-token format.

## Recommendation

**Retain the current X.509 delegation for now.** Keep the RFC 8693 exchanges
already used for per-call OAuth access. There is no identified counterparty in
this reference system that needs actor-token interoperability, while a
replacement would have to rebuild the tested revocation, money and evidence
profile. Smaller headers and simpler parsing are possible benefits to measure,
not evidence that the migration preserves the existing controls.

I would reconsider if a bank/platform partner supplies a stable profile and
sandbox, the profile preserves or deliberately strengthens the properties in
the table, and a prototype demonstrates a worthwhile operational benefit with
passing golden, mutation and differential checks. Owner choices then include
the signing service, offline versus introspection dependency, possession model,
historical evidence format and bounded rollout. Until then, take no new ADR
number, change no wire contract, and make no token-compatibility claim.
