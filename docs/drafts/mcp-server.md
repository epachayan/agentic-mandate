# Draft: MCP server for payment status (roadmap task 6)

Status: proposed on 2026-12-30, not accepted. No code exists. When accepted it becomes ADR D39.

Another agent that a user trusts can ask "was this bill paid?" without a custom integration. It can only
ask. Paying through MCP is out of scope until a separate review (roadmap task 6).

## Source

[MCP specification 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization), the
current version when read on 2026-12-30, with its pages on Streamable HTTP, tools and security best practices.
The two sub-pages on authorization server discovery and on authorization security considerations have not been
read yet; read them before writing code. The points that shape this design:

| The specification says | Consequence here |
|---|---|
| the server MUST publish protected resource metadata (RFC 9728) and accept only tokens issued for it | its own audience, `mandate-mcp`, in Keycloak |
| it MUST NOT pass a client's token on | it exchanges the token (RFC 8693) for one with audience `bank-agent` |
| 403 with `insufficient_scope` names the scopes an operation needs | one scope per tool |
| there is no per-tool authorization mechanism; `tools/list` MAY vary with the token | each call checks its tool's scope in code, and the list shows only permitted tools |
| tool annotations are untrusted | `readOnlyHint` is set, but nothing relies on it |
| the protocol is stateless; servers MUST validate `Origin` | no session store; an unknown `Origin` gets 403 |
| dynamic client registration is deprecated | clients are registered in Keycloak by hand |

## Proposal

1. *A fifth small service*, `services/mcp-py`, with its own SPIFFE identity, public endpoint and network policy.
   Not a route on the orchestrator, which holds refresh tokens and can pay.
2. *One tool first:* `payment_status(payment_id)` returns status, amount, currency, payee display name and times. An
   `unresolved` payment is described as "not known yet, do not pay again" (ADR D35). It never returns account
   numbers, the receipt, the mandate, the policy reasons or another user's payment (not found instead).
3. *A new scope, `payments:read`, at the bank agent.* Today `GET /v1/payments/{id}` needs `payments:initiate` and a
   delegation certificate. An MCP token must never hold a scope that can pay. So the bank gets a read route
   for a separate caller list (`Bank:StatusReaderIds`), which accepts that identity and that scope only and is refused
   everywhere else, as the operator is (ADR D27).
4. *The user is the token's `sub`.* No tool takes a user id.
5. *Tool results are data.* The payee name comes from the bank registry. The email's reference text is not
   returned, because it could carry instructions to the calling agent.
6. *Production refuses* http endpoints, a missing audience, an empty caller list, and any configured scope that can pay.

**Tests, each with a mutation check:** wrong audience, expired token, missing scope, another user's payment, a token
passed through to the bank, the MCP identity on every other bank route, unknown `Origin`, unresolved wording; and an
end-to-end step with a real token exchange.

**Rejected.** Giving the MCP server the orchestrator's identity or `payments:initiate`. Issuing it a run certificate: it
is not a run, and certificates carry authority to act.

**Limits.** A client the user has authorised can see that user's payments for as long as its token lives. The new
service is one more public endpoint.

## Questions for the owner

1. May this be a fifth service? Recommended: yes.
2. Should there also be `list_recent_payments` (last 20)? Without it an agent must already know the payment id, which
   the user sees in no message today. Recommended: yes, under the same scope and with the same fields.
3. Only clients registered by hand? Recommended: yes for now.
