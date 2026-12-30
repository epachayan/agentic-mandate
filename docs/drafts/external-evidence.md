# Draft: evidence from outside Mandate (rest of roadmap task 7)

Status: Part A was accepted and built on 2026-12-30 (ADR D40). Part B is proposed; no code exists.

`make demo` now shows what a dishonest keeper of the evidence can do (docs/demo.md, "The keeper of the
evidence lies"): sign another outcome, or move the acceptance time. Two outside signatures narrow that.

| Gap | Outside evidence | Afterwards |
|---|---|---|
| the outcome is the bank agent's word | the external bank's own signed response | a changed outcome contradicts the bank's signature |
| time is Mandate's own clocks | an RFC 3161 timestamp on each signed tree head | a log head cannot be made up later with an earlier date |

## Part A: the bank's signed response

Done: ADR D40 in [decisions.md](../decisions.md).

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

## Question for the owner

Which timestamp authority? Tests would use a fake one; a real one is a third party the owner has to choose.
