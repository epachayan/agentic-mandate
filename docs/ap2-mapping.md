# AP2 mapping and recommendation

Design note, read on 2026-12-29. Recommendation: **align some parts**. This is a
comparison, not a compatibility claim or a proposal to change the payment rail.

## Sources and scope

The official [AP2 specification](https://ap2-protocol.org/ap2/specification/)
identifies itself as **v0.2**. The pages below were read on 2026-12-29; they do not
give a separate publication date. The official repository's HEAD observed that
day was [`e1ea56db72a6385bce3e5c1112b3a56ce60acb43`](https://github.com/google-agentic-commerce/AP2/commit/e1ea56db72a6385bce3e5c1112b3a56ce60acb43).
That observation does not establish the deployed website's build commit. This
note uses the website's v0.2 open/closed Checkout and Payment Mandates, not earlier
terminology. [AP2: Mandates](https://ap2-protocol.org/ap2/specification/#mandates).

The other standard is [RFC 9396, OAuth 2.0 Rich Authorization Requests, May
2023](https://www.rfc-editor.org/rfc/rfc9396.html), read on the same date.

Mandate's implemented baseline is `work/mandate-tasks` at `d6f9d1c`, with
[tokens](../contracts/tokens.md), [delegation](../contracts/delegation.md),
[evidence](../contracts/evidence.md), [canonical intent](../contracts/canonical-intent.md)
and ADRs D3-D6, D13-D27, D30 and D35 in [decisions.md](decisions.md). D35 is now
implemented and merged. This recheck updates its receipt and unknown-outcome
comparison; it does not reassess the AP2 specification or claim interoperability.

## Comparison

The status column is this note's judgement: `match` means a shared property,
`partial` means a similar objective with different artefacts or trust boundaries,
and `gap` means a missing counterpart. It does not mean wire interoperability.

| Concern | Mandate: repository behavior | AP2: specification behavior | Match / partial / gap | Note and exact AP2 section |
|---|---|---|---|---|
| What the user approves | A WhatsApp reply approves one intent; the gateway signs an assertion binding its hash and displayed payee text. The user does not sign with a personal key. [tokens section 2](../contracts/tokens.md#2-approval-assertion-issued-by-the-gateway-verified-by-the-bank-agent), D4/D30. | A Trusted Surface obtains consent to closed Checkout and Payment Mandates, or open constraints. | partial | One bill payment lacks a merchant-signed checkout. [Direct](https://ap2-protocol.org/ap2/specification/#direct-human-present), [Checkout Usage](https://ap2-protocol.org/ap2/checkout_mandate/#usage). |
| Signer and key | Gateway ES256 approval key; bank ES256 receipt key; trust authority intermediate signs agent certificates. Secrets are separated (D3). [tokens: Keys](../contracts/tokens.md#keys). | A User Credential holder or trusted Agent Provider signs; the latter must isolate its signing key from the agent. | partial | Gateway resembles the provider-backed model, but has no AP2 credential presentation. [Trusted Agent Provider](https://ap2-protocol.org/ap2/agent_authorization/#trusted-agent-provider), [User Credential](https://ap2-protocol.org/ap2/agent_authorization/#user-credential). |
| Amount, payee, currency and expiry | JCS intent hash binds amount, currency, registry payee, mandate, reference and subject. Assertion expires after 15 min; certificate has its own validity and ceiling. Expiry is not in the six-field intent. [canonical-intent](../contracts/canonical-intent.md), [delegation section 4](../contracts/delegation.md#4-claims). | Closed payment binds checkout hash, payee, payment amount/currency and instrument; `exp` is optional. Amount uses integer minor units. | partial | Conversion from Mandate decimal strings needs explicit currency rules; registry IDs need merchant identity mapping. [Payment Mandate Schema](https://ap2-protocol.org/ap2/payment_mandate/#mandate-schema), [Checkout Mandate Schema](https://ap2-protocol.org/ap2/checkout_mandate/#mandate-schema). |
| Narrowing and revocation | Run/payment certificates narrow scopes, ceiling, currency and TTL; payment fixes payee. Signed revocation lists fail closed after 30 s staleness; principal blocks stop fresh issuance (D13-D19/D23). [delegation sections 6-8](../contracts/delegation.md#6-verification). | Open mandates bind an agent key; closed mandates must preserve fixed claims and satisfy every constraint. Management is recommended, but external management is outside scope. | partial | No equivalent bounded revocation-list protocol is specified in these sections; agent-to-agent delegation is also outside scope. [Verification rules](https://ap2-protocol.org/ap2/agent_authorization/#verification-and-processing-rules), [Mandate Management](https://ap2-protocol.org/ap2/implementation_considerations/#mandate-management), [Agent-to-Agent Delegation](https://ap2-protocol.org/ap2/specification/#agent-to-agent-delegation). |
| Replay protection | Unique approval `jti`; request key plus fingerprint; same request returns the same payment; bank uses payment ID as its idempotency key. A fresh approval can authorize the same intent (T6/T6a). [PaymentService](../services/bank-agent-cs/src/Mandate.Bank.Application/PaymentService.cs), [security](security.md). | Agent must avoid overlapping closed mandates without rejection receipts; recipients may reject overlaps or invalidate tokens. | partial | Hash equality alone is not consumption. Retain Mandate's atomic consumption and rail idempotency. [Double Spend](https://ap2-protocol.org/ap2/security_and_privacy_considerations/#double-spend). |
| Receipt | Bank signs intent hash, outcome, payment/approval IDs, acceptance time and delegation serial. D35 adds a signed interim `unresolved` receipt; a final settled, failed or rejected receipt replaces it. Operator closure signs `resolved_by` and `bank_reference`. [tokens section 3](../contracts/tokens.md#3-payment-receipt-issued-by-the-bank-agent), [JwsReceiptSigner](../services/bank-agent-cs/src/Mandate.Bank.Infrastructure/JwsReceiptSigner.cs). | Signed checkout/payment receipts reference the closed mandate hash; payment receipt has payment ID and optional confirmation IDs, with Success/Error statuses. | partial | A Mandate receipt is the bank agent's statement, not an external bank ledger attestation; the interim receipt determines no outcome and an operator can be wrong. [Checkout Receipt](https://ap2-protocol.org/ap2/checkout_mandate/#checkout-receipt), [Payment Receipt](https://ap2-protocol.org/ap2/payment_mandate/#payment-receipt). |
| Dispute evidence | Operator-only bundle joins assertion, intent, delegation and receipt with issuance/revocation audit segment, checkpoint and Merkle inclusion proof. Offline verification supports versions 1 to 4 (D25-D27, D36, D40). [evidence](../contracts/evidence.md). | Mandates and receipts join for dispute verification; retrieval and retention are outside scope. | partial | Shared goal: verify linked signed records. Mandate adds its own log proof, but lacks merchant checkout evidence. [Dispute Evidence](https://ap2-protocol.org/ap2/specification/#dispute-evidence), [Verification: Dispute](https://ap2-protocol.org/ap2/specification/#dispute). |
| User not present | Existing bank mandate, policy and prior-payee/amount checks can allow payment without a new tap. Sender rules can add approval; From remains unauthenticated (D31/D34). No user-signed portable open mandate. [policy](../policy/payments.rego), [graph rules](../services/orchestrator-py/src/mandate_orchestrator/graph/rules.py). | User authorizes open mandates with `cnf`; agent signs closed mandates and presents the chain. | gap | Bank consent plus policy is not this credential chain. Mandate also shares an orchestrator SVID rather than a per-run key (D19). [Autonomous](https://ap2-protocol.org/ap2/specification/#autonomous-human-not-present), [SD-JWT Mandates](https://ap2-protocol.org/ap2/agent_authorization/#mandates-using-sd-jwt-vcs). |

## Unknown outcome

The inspected AP2 v0.2 pages do not specify a settlement recovery state machine
for a silent merchant or bank. I checked [Payment Receipt and
ReceiptStatus](https://ap2-protocol.org/ap2/payment_mandate/#payment-receipt),
[Checkout Receipt](https://ap2-protocol.org/ap2/checkout_mandate/#checkout-receipt),
[Action Authorization and Errors](https://ap2-protocol.org/ap2/agent_authorization/#action-authorization),
[Double Spend](https://ap2-protocol.org/ap2/security_and_privacy_considerations/#double-spend),
[Flow Examples](https://ap2-protocol.org/ap2/flows/) and
[Shopping Agent responsibilities](https://ap2-protocol.org/ap2/implementation_considerations/#shopping-agent).
The latter covers receipt management, not a rail-specific retry deadline. This is
an absence in those pages, not a claim about every underlying commerce/payment
protocol. AP2's `unresolved_constraint` is an authorization error, not an unknown
settlement result. [Errors](https://ap2-protocol.org/ap2/agent_authorization/#errors).

D35 now implements a durable pre-send marker, a 23 h resubmission cutoff within
the bank's 24 h idempotency window, an `unresolved` state holding the reservation,
continued polling when a bank ID exists, and operator reconciliation otherwise.
A POST 503 is ambiguous. An interim signed receipt reports the unknown outcome;
the final receipt replaces it and identifies an operator-recorded answer.
[SettlementProcessor](../services/bank-agent-cs/src/Mandate.Bank.Application/SettlementProcessor.cs),
[ReconciliationService](../services/bank-agent-cs/src/Mandate.Bank.Application/ReconciliationService.cs),
[evidence contract](../contracts/evidence.md).

The merged tests cover lost replies, held reservations, stale-worker refusal,
deadline expiry and a slow token request; workflow and verifier tests check the
interim warning and undetermined outcome.
[PaymentOutcomeTests](../services/bank-agent-cs/tests/Mandate.Bank.Tests/PaymentOutcomeTests.cs),
[InteropTests](../services/bank-agent-cs/tests/Mandate.Bank.Tests/InteropTests.cs),
[workflow tests](../services/orchestrator-py/tests/test_workflow.py),
[verifier tests](../tools/mandate-verify/test_mandate_verify.py).
Safety still assumes bank idempotency and synchronised clocks; a local deadline
check cannot fence arbitrary suspension after it. A single operator can be wrong,
a fresh run can pay the same bill again, and an old interim bundle cannot prove
the current or eventual outcome. [D35 limits](decisions.md#payment-outcomes-d35),
[operations](operations.md#reconciling-a-payment-with-an-unknown-outcome), [security limits](security.md#residual-risks-and-assumptions).

My judgement: an adapter must preserve uncertainty rather than translate silence
to a definitive failure. Never infer safety to issue a new payment merely from
the absence of a receipt. Any future integration needs an explicit recovery
contract with the chosen rail and counterparties.

## What RFC 9396 would add

RFC 9396 supplies structured `authorization_details` alongside or instead of
coarse scopes; the API defines each type's semantics. The request value is an
array, with required `type` in each object. [Sections 2-3.1](https://www.rfc-editor.org/rfc/rfc9396.html#section-2).

Illustrative only: one object in such an array for a fictitious Mandate API. The
URI and fields below define a proposed local profile, not a registered type or
an RFC-defined payment schema. API-specific extensions are permitted.
[Sections 2.1-2.2](https://www.rfc-editor.org/rfc/rfc9396.html#section-2.1).

```json
{
  "authorization_details": [
    {
      "type": "https://mandate.example/authorization/payment",
      "locations": ["https://bank-agent.example/v1/payments"],
      "actions": ["initiate"],
      "mandate_id": "mandate_demo",
      "payee_id": "payee_bescom",
      "amount": "2450.00",
      "currency": "INR",
      "reference": "BILL-DEMO-001",
      "valid_until": "2026-12-29T12:15:00Z",
      "intent_hash": "<hash of the six-field canonical intent>"
    }
  ]
}
```

Proposed implementation: bind the subject from the authenticated OAuth grant,
resolve `payee_id` only through the registry, and define expiry and exact-amount
enforcement in that profile. Model output must never populate authority fields.
This could replace the custom transport of fine-grained authority in the payment
certificate, if a later ADR chooses token-based delegation. It would not replace
bank policy, approval consumption or settlement idempotency.

The authorization server and resource server must agree on interpretation and
enforcement. Request JSON alone is not a grant or a signed display record;
resource servers receive granted details through tokens or introspection.
[Sections 9 and 11.1](https://www.rfc-editor.org/rfc/rfc9396.html#section-9).
It gives no standalone proof of what a WhatsApp user saw; retain D30's separate
approval evidence. Protect detailed payment data in transit and storage.
[Security and Privacy, sections 12-13](https://www.rfc-editor.org/rfc/rfc9396.html#section-12).

## Recommendation

**Align some parts.** Keep the current bank registry, gateway approval, fixed
authority mapping and beside-the-money policy. Use the comparison as a design
review vocabulary for distinct consent, authority and outcome records. AP2's
deterministic Trusted Surface and verifier responsibilities fit this direction.
[Agentic vs Non-Agentic](https://ap2-protocol.org/ap2/specification/#agentic-vs-non-agentic).

My judgement: full adoption has no demonstrated counterparty benefit for this
single-bank bill-payment reference. Costs would include merchant checkout
integration, credential issuance/trust lists, SD-JWT disclosure processing,
agent-key lifecycle, identity/amount conversion, new contract vectors and recovery
tests. A label or token-format conversion would not supply these behaviors.

Reconsider if a bank/merchant partner requires a stable, testable profile and
offers a sandbox, with agreed revocation, replay and unknown-outcome semantics.
First resolve the v0.2 documentation discrepancies: Type sections use versioned
`vct` values while schema rows omit suffixes, and the generic receipt uses
`result` while payment/checkout receipts use `status`.
[Checkout Type/Schema](https://ap2-protocol.org/ap2/checkout_mandate/#type),
[Payment Type/Schema](https://ap2-protocol.org/ap2/payment_mandate/#type),
[Action Authorization](https://ap2-protocol.org/ap2/agent_authorization/#action-authorization).
The owner would need to approve a separate implementation ADR and contract
changes. This note authorizes no code work.
