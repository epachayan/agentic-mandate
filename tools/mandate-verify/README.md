# mandate-verify

Offline checks with public material only: the trust bundle (root and intermediate certificates)
and the JWKS of the gateway, the bank agent and the trust authority. Python 3.12+ and
`cryptography`.

## Evidence bundle

```sh
python tools/mandate-verify/mandate_verify.py bundle.json --trust-bundle bundle.pem \
  --gateway-jwks gateway-jwks.json --bank-jwks bank-jwks.json --trust-jwks trust-jwks.json
```

Checks a payment's evidence bundle (versions 1 and 2, [contracts/evidence.md](../../contracts/evidence.md)).
The receipt, the approval assertion, the delegation chain (rules R1 to R11 at acceptance time, with
revocations taken from the audit segment) and the audit segment must agree. For version 2, the
segment's last entry must be proven included in a signed tree head, and the segment must reach
past acceptance. Every failure is printed by name (`FAIL intent_mismatch: ...`); the exit code is 0
only when all checks pass.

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

The tests use one valid bundle and one broken bundle per failure type, the independent Merkle
vectors (`contracts/testdata/merkle-vectors.json`), and proofs served by the Go trust authority.
