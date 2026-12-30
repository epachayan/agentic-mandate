# mandate-verify

Offline checks with public material only: the trust bundle (root and intermediate certificates)
and the JWKS of the gateway, the bank agent and the trust authority. Python 3.12+ and
`cryptography`.

## Evidence bundle

```sh
python tools/mandate-verify/mandate_verify.py bundle.json --trust-bundle bundle.pem \
  --gateway-jwks gateway-jwks.json --bank-jwks bank-jwks.json --trust-jwks trust-jwks.json \
  --aspsp-jwks external-bank-jwks.json --aspsp-iss EXTERNAL_BANK_ISSUER
```

Checks a payment's evidence bundle (versions 1 to 4, [contracts/evidence.md](../../contracts/evidence.md)).
The receipt, the approval assertion, the delegation chain (rules R1 to R11 at acceptance time, with
revocations taken from the audit segment) and the audit segment must agree. From version 2, the
segment's last entry must be proven included in a signed tree head, and the segment must reach
past acceptance. Version 3 adds the bank's record of the policy decision (ADR D36), version 4
the external bank's own signed answer (ADR D40): get its keys and issuer from that bank, not from Mandate. Without the two
`--aspsp` options the answer is not checked, which a note says. Every failure is printed by name (`FAIL intent_mismatch: ...`); the exit code is 0
only when all checks pass.

Then it answers ten dispute questions (ADR D38), each as *settled*, *contradicted* or *cannot be
determined*, with the claim, the source and the limits:

```text
settled              The bank agent's receipt records this payment as paid [recorded_paid]
                     why: receipt_settled, receipt_status "settled", stated_by "bank_agent", ...; source: the bank agent's signature
                     limit: This is what the receipt says, not the external bank's ledger
cannot be determined The money moved at the external bank [bank_ledger_paid]
```

Two questions are never answered from a bundle: whether the money moved at the external bank, and whether
the user understood the prompt. An answer does not change the exit code: a genuine receipt for a rejected
payment is valid evidence, so it exits 0 and contradicts "paid". `--format json` prints the checks and the
answers as one document; read `verification.valid` before the answers. The rules are in the contract.

## Audit log consistency

```sh
python tools/mandate-verify/mandate_verify.py consistency old.jws new.jws proof.json --trust-jwks trust-jwks.json
```

Checks that the trust authority's audit log behind a newer signed tree head extends the one behind
an older head (`GET /v1/audit/consistency`, RFC 9162 section 2.1.4). A monitor runs this against
every new head it fetches; a failure means history was rewritten (docs/operations.md).

## Tests

```sh
python -m unittest discover -s tools/mandate-verify -v
```

The tests use one valid bundle, one broken bundle per failure type, one bundle per verdict, the independent Merkle
vectors (`contracts/testdata/merkle-vectors.json`), and proofs served by the Go trust authority.
