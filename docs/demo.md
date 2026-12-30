# Demo: containing a rogue agent

About five minutes, on the e2e stack, with fakes only: no real WhatsApp, Gmail, bank or model
credentials. It shows what the Agent Trust Layer contains when the orchestrator is compromised, and
how a disputed payment is settled offline.

## Run it

| Where | Command |
|---|---|
| Linux (Postgres, NATS, OPA, Keycloak as in `tests/e2e/run.sh`) | `make demo` |
| Windows (Rancher Desktop) | `./tests/e2e/rancher.ps1 -Demo` or `rdctl shell -- sh /mnt/c/<repo>/tests/e2e/rancher.sh --demo` |

`make demo` starts a fresh stack (`tests/e2e/run.sh`), runs the user journey up to the paid bill
(`JOURNEY_SKIP_TRUST_STEPS=1 tests/e2e/journey.py`: link the account, connect Gmail, find the
BESCOM bill, approve on WhatsApp, settle), then runs `tests/e2e/demo_rogue_agent.py`. The demo
prints each step with `ok` or `FAIL` and ends with `DEMO PASS` or `DEMO FAIL`. Its exit code is
non-zero if any expected refusal does not happen.

The attacker in steps (b) and (c) holds the orchestrator's SPIFFE identity (its SVID) and can get
user-delegated access tokens exactly as the orchestrator does. That is the worst case the trust
layer is designed for: everything the orchestrator itself is allowed to do, it can do.

## The script

### (a) A normal bill is paid, and its evidence verifies

```text
== (a) a normal bill was paid; the evidence bundle verifies with mandate-verify
   .    receipt signed by the bank agent: settled
   .    approval assertion signed by the gateway
   .    audit chain: N entries, seq a to b
   .    checkpoint signed by the trust authority over b entries
   .    delegation verifies at accepted_at: payment certificate <serial> for payee-bescom
   ok   evidence for pay_... (245000 minor to payee-bescom) verifies
   .    settled: ... (seven questions)
   .    cannot be determined: The money moved at the external bank
   .    cannot be determined: The user read and understood the amount and the payee
   ok   every answerable dispute question is settled, and the other two stay open
```

The bank exports the bundle to the operator only (`GET /v1/payments/{id}/evidence?sub=`, with the
trust-operator SVID and a `mandate-operator` token for `evidence:read`; ADR D27,
`contracts/evidence.md`). It is version 4: it holds the policy decision that accepted the payment
(ADR D36) and the external bank's own signed answer (ADR D40); the audit entries end shortly after the payment was
accepted, and the last one is proven included in the trust authority's signed tree head (ADR D26).
`tools/mandate-verify` checks it with only public material: the trust bundle and the three JWKS
files. To run it by hand on the saved bundle:

```sh
python tools/mandate-verify/mandate_verify.py /tmp/e2e/demo-evidence/bundle.json \
  --trust-bundle /tmp/e2e/pki/delegation/bundle.pem --gateway-jwks /tmp/e2e/demo-evidence/gateway-jwks.json \
  --bank-jwks /tmp/e2e/demo-evidence/bank-jwks.json --trust-jwks /tmp/e2e/demo-evidence/trust-jwks.json \
  --aspsp-jwks /tmp/e2e/keys/aspsp-jwks.json --aspsp-iss 0015800001041RHAAY
```

**Proves:** the payment was made with a payment certificate issued under a run certificate for this
user, narrower than its run, logged by the trust authority, not revoked when the payment was
accepted, and bound to the gateway-signed approval and the bank receipt by the intent hash, the
user and the approval id.

**Does not prove:** that the money moved at the external bank, or that the user understood the prompt.
mandate-verify says so itself, as two questions it cannot determine (ADR D38).

### (b) A compromised run asks for more than it was given

```text
   ok   run certificate issued (ceiling 5,000.00 INR)
   ok   payment sub-agent one paisa above the run ceiling: ceiling_exceeds_parent
   ok   a valid payment sub-agent for BESCOM, 100.00 INR (the attacker steals it)
   ok   stolen certificate used for another payee: hard deny payee_mismatch_delegation
   ok   not approvable: no prompt can unlock it
   ok   nothing reached the bank
```

**Proves:** the trust authority enforces narrowing when it issues; the bank re-checks the certificate
beside the money and refuses a payee the certificate does not name, as a hard deny that no approval
can override.

**Does not prove:** that a compromised orchestrator cannot pay BESCOM up to the run's ceiling with
the user's approval. It can ask for that, and that is what the user approves on WhatsApp; the
trust layer limits the blast radius, it does not judge intent.

### (c) The operator revokes the run

```text
   ok   before: the sub-agent's delegation is accepted
   ok   operator revoked run run_demo...: 2 certificates
   ok   bank refuses the payment sub-agent after 0.2 s (bound 30 s): delegation_revoked
   ok   gateway refuses the run's mail read after 0.2 s: delegation_revoked
```

The measured times come from the `io.mandate.trust.revoked.v1` event over JetStream. The bound
holds even without the event: verifiers fail closed when their signed list is older than 30 s.

**Does not prove:** anything about a verifier that is down or partitioned. Such a verifier refuses
everything once its list is stale (fail closed), which is an availability cost, not a leak.

### (d) Dispute: "I never approved that payment"

```text
   approval apv_...: decision approved by ['whatsapp_reply'] for sub <user>, intent_hash <h>
   receipt  pay_...: settled, approval_jti apv_..., delegation_serial <serial>
   ok   offline: the gateway-signed approval, the delegation chain and the bank receipt agree
   ok   the bank cannot drop the approval from the evidence: assertion_missing
   ok   nor swap the payee: intent_mismatch
```

**Proves:** the approval was signed by the gateway for this exact intent (amount, payee, mandate,
reference) after a reply from the WhatsApp number bound to the user's verified phone, and the bank
receipt names that approval and that payment certificate.

**Does not prove:** that the person holding the phone read the prompt, or that it was the user and
not someone with their unlocked phone. Nor does it prove anything about the bank's own ledger
beyond its signed receipt, or about audit entries before the bundle's segment. It also does not
prove that the signed tree head is the one everyone else saw; a monitor checks that with
consistency proofs between heads (ADR D26, docs/operations.md).

## The keeper of the evidence lies

`tests/e2e/demo_hostile_custodian.py` runs next. The bank agent stores the evidence and exports it, so
this part asks what the bundle of step (a) is still worth when the bank agent's database, or its receipt
key, is in the wrong hands. Every attack states in advance what `mandate-verify` must report. The demo ends
with `CUSTODIAN DEMO PASS` only if each one ends exactly as stated, including the ones that succeed.

| The attacker holds | Attack | Result |
|---|---|---|
| the database | changes the payee | caught: `intent_mismatch`, `certificate_invalid`, `decision_evidence_mismatch` |
| the database | deletes the approval | caught: `assertion_missing` |
| the database | edits the policy decision | caught: `decision_evidence_mismatch` |
| the database | puts back an earlier, genuine `unresolved` receipt | caught: `bank_response_mismatch` (ADR D40) |
| the database | does the same and hides the external bank's answer | **not caught**: `recorded_paid` and `bank_confirmed_paid` cannot be determined |
| the receipt key | signs for another payee | caught: `intent_mismatch`, `certificate_invalid` |
| the receipt key | signs the user's answer itself | caught: `assertion_invalid` |
| the receipt key | moves acceptance back by a day | caught: `certificate_invalid`, `assertion_invalid` |
| the receipt key | signs `failed` for a payment that was made | caught: `bank_response_mismatch` |
| the receipt key | does the same and hides the external bank's answer | **not caught**: `recorded_paid` is contradicted, wrongly; `bank_confirmed_paid` cannot be determined |
| the receipt key | claims that no approval was needed | **not caught**, but `gateway_approval` cannot be determined |
| the receipt key | invents the policy reasons, removes the model claim | **not caught**: `decision_record` stays settled |
| the receipt key | moves acceptance back to when the approval was signed | **not caught**: a revocation in between could be hidden |
| the receipt key | reports a second payment under one approval | **not caught** by one bundle; two bundles show the same `approval_jti` |

**Still stands:** who was authorised to pay whom, up to how much, and what the user approved. Those are signed
by the trust authority and the gateway, whose keys the bank agent does not hold. The trust authority's log
names the payee of the payment certificate even if the bank agent deletes the payment.

**Rests on the bank agent's word alone:** the outcome when the external bank's signed answer is missing, the acceptance time (within the validity of the
certificates and the approval), the policy decision record, and that every payment and the latest receipt were
shown. A receipt that someone else kept exposes a later one with another outcome.

## What the demo does not cover

- A compromised trust authority: it can mint certificates within its caps but cannot pay or
  approve (it holds no approval, receipt or Open Banking key). See docs/security.md T21.
- A compromised gateway signing approvals: that is the approval trust root, out of scope here.
- Timing under load: the times above are on an idle stack.
