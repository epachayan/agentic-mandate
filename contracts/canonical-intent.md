# Canonical payment intent

A payment intent is what the user approves and what the bank agent executes. The approval assertion
and the payment receipt both carry its hash, which is how the three services prove they are talking
about the same payment without trusting each other's copy.

## Shape

A JSON object with exactly these six members, every value a string:

| Member | Rule |
|---|---|
| `amount` | Decimal, two fraction digits, no sign, no exponent: `^(0|[1-9][0-9]{0,11})\.[0-9]{2}$`, must be > 0 |
| `currency` | ISO 4217 alphabetic code, `^[A-Z]{3}$` |
| `mandate_id` | The VRP consent / mandate id the payment draws on, 1-128 chars |
| `payee_id` | Id of a payee already registered with the bank agent, 1-128 chars |
| `reference` | Remittance reference, 1-35 Unicode code points (not UTF-16 units, not bytes), no code point below U+0020 and no U+007F |
| `subject` | OIDC `sub` of the user the money belongs to, 1-255 chars |

Unknown members are rejected, not ignored. There is deliberately no account number in the intent:
the payee is resolved from the bank agent's registry, never from an email.

## Hash

`intent_hash = base64url_nopad(SHA-256(UTF-8(JCS(intent))))`

JCS is RFC 8785. Because the intent is a flat object of strings with ASCII keys, JCS reduces to:

1. members sorted by key (byte order equals UTF-16 order for ASCII keys);
2. no insignificant whitespace;
3. strings serialised as ECMAScript `JSON.stringify` does: escape `"` and `\`, use `\b \f \n \r \t`
   for those controls, `\u00xx` (lowercase hex) for every other code point below U+0020, and emit
   everything else, including non-ASCII, as literal UTF-8. U+2028/U+2029 are NOT escaped.

Each language has a ~30 line implementation of exactly this subset, and each one is tested against
`testdata/intent-vectors.json`. Library JSON encoders are not used for the hash because each escapes
differently by default (Go escapes `<>&` and U+2028, System.Text.Json escapes non-ASCII).
