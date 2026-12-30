# Tokens and signed artefacts

Three kinds of signed object cross service boundaries. Each has its own `typ` header so one can
never be replayed as another (RFC 8725 §3.11).

## 1. User-delegated access tokens (Keycloak, RFC 9068 JWT profile)

How the orchestrator gets them:

1. **Account linking, once per user** - OAuth 2.1 authorization code + PKCE (S256) against the
   `mandate` realm, client `mandate-agent`, scopes `openid offline_access phone email`. The
   orchestrator keeps only the refresh token, encrypted (AES-256-GCM, AAD = `sub`).
2. **Per call** - refresh grant for a fresh user token, then RFC 8693 token exchange to down-scope it
   to exactly one audience and the scopes that call needs:

| Call | `audience` | `scope` |
|---|---|---|
| gateway: read bill emails | `gateway` | `mail:read` |
| gateway: request approval | `gateway` | `approvals:request` |
| gateway: notify user | `gateway` | `notify:send` |
| bank-agent: list payees/mandates | `bank-agent` | `payees:read` |
| bank-agent: evaluate / submit payment | `bank-agent` | `payments:initiate` |

The client authenticates with `private_key_jwt` (RFC 7523) in production; `client_secret_basic`
is allowed only for local development.

What every resource server checks, in this order, and rejects with 401/403 on failure:

| Claim | Rule |
|---|---|
| header `alg` | in allow-list `RS256, PS256, ES256`; never `none`, never HS* |
| header `typ` | `at+jwt` or `JWT` (Keycloak emits `JWT`) |
| `iss` | equals the configured realm issuer exactly |
| `aud` | contains the service's own audience |
| `exp`, `nbf`, `iat` | valid, 30 s leeway |
| `azp` | in the service's allow-list of agent clients (`mandate-agent`) |
| `scope` | contains the scope the endpoint requires |
| `sub` | present; every resource is looked up under it |
| `phone_number`, `phone_number_verified` | gateway only: where approvals and WhatsApp notifications go. Body fields can never redirect them. |
| `email`, `email_verified` | gateway only: where email notifications go |

### Other agents: the MCP server (ADR D39)

An MCP client signs the user in itself (code + PKCE, with consent) and never holds a token that is good at the bank agent:

| Token | `audience` | `scope` | `azp` | Held by |
|---|---|---|---|---|
| the client's | `mandate-mcp` | `payments:status` | a client registered by hand | the MCP client |
| after the MCP server's exchange | `bank-agent` | `payments:read` | `mandate-mcp` | the MCP server |

`payments:read` opens the bank agent's payment status routes only, and only for the MCP server's SPIFFE ID and client. It
cannot pay. The agent's client cannot get either scope. These tokens carry no email and no phone number.

## 2. Approval assertion (issued by the gateway, verified by the bank agent)

Minted only after the gateway has (a) verified the WhatsApp webhook signature, (b) matched the
replying `wa_id` to the phone number bound when the approval was requested, (c) checked the
approval is still pending and unexpired.

JWS compact, `ES256`.

```
header  { "alg": "ES256", "typ": "mandate-approval+jwt", "kid": "<gateway key id>" }
payload {
  "iss": "https://gateway.mandate.internal",
  "aud": "bank-agent",
  "sub": "<user sub>",
  "jti": "<approval id>",          // single use: the bank agent records it
  "iat": 1762500000,
  "exp": 1762500900,               // iat + 15 min
  "intent_hash": "<canonical intent hash>",
  "decision": "approved",
  "amr": ["whatsapp_reply"],
  "display": {                     // what the WhatsApp prompt showed (ADR D30)
    "payee_name": "BESCOM",
    "masked_account": "XXXXXXXX1234"
  }
}
```

`display` holds the payee text exactly as the prompt showed it, after the gateway's sanitising:
code points below U+0020 and U+007F become a space, white space (Go `unicode.IsSpace`) is trimmed
at both ends, then the text is cut to 60 code points (`payee_name`) or 24 (`masked_account`).
Vectors: `testdata/approval-display-vectors.json`.

The boundary vector retains 59 ASCII characters followed by U+1F50C as the 60th code point,
and drops the following ASCII character. A UTF-16 code-unit slice would split its surrogate
pair and is not conformant. This rule does not normalise Unicode, remove format characters,
preserve grapheme clusters or guarantee that two registry entries have different displays.

Bank-agent checks: signature against gateway JWKS; `typ`; `iss`; `aud`; `exp` (30 s leeway);
`sub` equals the access token's `sub`; `intent_hash` equals the hash it computes from the request
body; `decision == "approved"`; `jti` not seen before (unique constraint, stored with the payment);
`display` present with two strings (else `display_missing`) and equal to the same sanitising of the
registry payee's display name and masked account (else `display_mismatch`). The intent hash binds
the payee id; `display` binds what the user was told about that payee, so an orchestrator that
sends one payee's id with another payee's name gets an approval the bank refuses.
That refusal depends on the sanitised displays differing: equal truncated names and masked
suffixes can collide. Exact string binding does not prove unique human-readable payee identity.
Single-use `jti` consumption is a separate store invariant from intent-hash comparison: the same
intent hash with a new request key cannot reuse a consumed approval. An idempotent retry of the
original request returns the existing payment.

## 3. Payment receipt (issued by the bank agent)

JWS compact, `ES256`, attached to every terminal or unresolved `payment.status_changed` event and returned by
`GET /v1/payments/{id}`.

```
header  { "alg": "ES256", "typ": "mandate-receipt+jwt", "kid": "<bank-agent key id>" }
payload {
  "iss": "https://bank-agent.mandate.internal",
  "sub": "<user sub>",
  "jti": "<payment id>",
  "iat": 1762500100,
  "intent_hash": "<canonical intent hash>",
  "status": "settled" | "failed" | "rejected" | "unresolved",
  "bank_payment_id": "<id from the bank, if any>",
  "end_to_end_id": "<end-to-end id sent to the bank>",
  "approval_jti": "<approval id, if approval was required>",
  "reason": "<machine reason code, if not settled>",
  "accepted_at": 1762500050,       // when the payment was accepted (contracts/evidence.md)
  "delegation_serial": "<serial>", // the payment certificate the bank verified, if a delegation was presented
  "resolved_by": "operator",       // only when an operator recorded the bank's answer (ADR D35), with
  "bank_reference": "<reference>", // the bank's reference for that answer
  "decision_evidence_version": 1,  // on every payment accepted with a decision record (ADR D36), with
  "decision_evidence_hash": "<base64url SHA-256>" // the digest of that record (contracts/evidence.md)
}
```

`unresolved` is an interim receipt: the payment may have reached the bank and the bank has not said
what happened. It proves neither payment nor non-payment, and a later receipt with the same `jti`
and a final status replaces it. `failed` means the payment provably never reached the bank, or the
bank confirmed it holds no such payment (`reason` `not_found_at_bank`).

## Keys

Each signer publishes `/.well-known/jwks.json` (EC P-256, `use: sig`, `alg: ES256`). Keys rotate
by adding a new `kid`, signing with it, and keeping the old key published for at least the
longest artefact lifetime (approval: 15 min; receipts: kept published for 400 days so archived
receipts stay verifiable). Private keys come from the secret store; in Kubernetes they are mounted
from a Secret managed by External Secrets / a KMS, never baked into images.
