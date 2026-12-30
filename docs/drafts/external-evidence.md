# Draft: evidence from outside Mandate (rest of roadmap task 7)

Status: proposed on 2026-12-30, not accepted. No code exists. When accepted it becomes ADR D40.

`make demo` now shows what a dishonest keeper of the evidence can do (docs/demo.md, "The keeper of the
evidence lies"): sign another outcome, or move the acceptance time. Two outside signatures narrow that.

| Gap | Outside evidence | Afterwards |
|---|---|---|
| the outcome is the bank agent's word | the external bank's own signed response | a changed outcome contradicts the bank's signature |
| time is Mandate's own clocks | an RFC 3161 timestamp on each signed tree head | a log head cannot be made up later with an earlier date |

## Part A: the bank's signed response

Source: the UK Open Banking [Read/Write API v4.0.1, domestic VRPs](https://openbankinguk.github.io/read-write-api-site3/v4.0.1/resources-and-data-models/vrp/domestic-vrps.html)
lists `POST /domestic-vrps` as "Signed Request Signed Response" and the status query as "Signed Response". The adapter
speaks v3.1 and ignores response signatures today. **To check first:** whether v3.1.11 says the same, and how a client
gets the bank's keys; the pages read name a trust anchor such as the directory, without a key format.

1. The adapter verifies `x-jws-signature` (PS256, the bank's pinned issuer and keys) over the exact response bytes.
2. A response with a *wrong* signature proves nothing: the outcome is unknown, as in ADR D35, never settled.
3. A response with *no* signature is used as today, but gives no outside evidence. A setting makes it required.
4. The last final response is stored with its header and exported in the bundle. mandate-verify checks the signature,
   the end-to-end id, the amount, the currency and the payee account, against pinned bank keys.
5. A new question, `bank_confirmed_paid`: settled when the bank's signed response says the payment completed. The existing
   `bank_ledger_paid` stays unanswerable: a signed statement is not the ledger.

**Cost:** the response holds account numbers, so the bundle would hold them too. The export is operator only (ADR D27).

## Part B: timestamps on tree heads

Source: [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) as updated by [RFC 5816](https://www.rfc-editor.org/rfc/rfc5816). The timestamp
authority receives a hash only.

1. The *audit monitor* asks for the timestamp, after it has accepted a head. It already keeps every accepted head
   and is separate from the trust authority. A failed request never fails the check; it raises its own alert.
2. The monitor needs a way out to one address on the internet, which it does not have today.
3. mandate-verify gets a command that checks a kept head with its timestamp: the hash, the policy, the signature, the
   certificate chain to a pinned root and its critical `timeStamping` usage, and prints the proven time.
4. The library we use (`cryptography`) cannot verify these tokens, so this needs a small parser, compared with
   `openssl ts -verify` in the tests.

**Limits.** A timestamp proves that a head existed at a time, not that everyone saw the same log, and not when a payment
was accepted; it bounds that time from above only. Tokens have to be stamped again before the authority's certificate
expires.

## Questions for the owner

1. Do both parts, or Part A only? Recommended: A first. It answers the question users ask ("was it paid?"), while B needs
   a hand-written parser for a smaller gain.
2. May bundles hold the account numbers in the bank's response? Recommended: yes, operator only, stated in the contract.
   Removing them would break the bank's signature.
3. Part A needs a new bundle version. Version 4 is reserved for the C2SP checkpoints, which nobody has started.
   Recommended: use 4 for this, and let C2SP take the next number.
4. For Part B, which timestamp authority? Tests use a fake one; a real one is a third party the owner has to choose.
