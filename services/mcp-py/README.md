# Mandate MCP server

Lets another agent, for example a chat assistant, ask about a user's payments over the
[Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28). It can only ask: no tool pays, and
the token this server gets for the bank agent cannot pay either (ADR D39). Python 3.12+.

| Tool | Answers |
|---|---|
| `list_recent_payments` | the user's last 20 payments, newest first |
| `payment_status(payment_id)` | one payment: status, what it means, amount, currency, payee name, times |

Neither returns an account number, receipt, reason or the bill's reference text. A payment of another user is "not
found". An unfinished payment, or no answer from the bank agent, always says not to pay again.

## A request

1. The client signs the user in at Keycloak (code + PKCE, with the user's consent) and gets a token for this server
   only: audience `mandate-mcp`, scope `payments:status`.
2. It POSTs one JSON-RPC message to `/mcp`. There is no session and no stream.
3. The server checks the token, exchanges it (RFC 8693) for one with audience `bank-agent` and scope `payments:read`, and
   asks the bank agent over SPIFFE mTLS as `mcp-server`. The client's own token goes no further.

Served methods: `server/discover`, `tools/list`, `tools/call`. Protocol version: 2026-07-28 only; an older client gets an
error that names it.

## Settings (`MANDATE_MCP_...`; `NAME_FILE` wins over `NAME`)

| Name | Meaning |
|---|---|
| `ENV` | production (default), staging, dev, test |
| `RESOURCE_URL` | the public address of the endpoint, for example `https://mcp.mandate.example/mcp` |
| `ALLOWED_CLIENTS` | Keycloak client ids that may call, comma-separated. Required |
| `ALLOWED_ORIGINS` | browser origins that may call; empty refuses every request with an `Origin` |
| `OIDC_ISSUER`, `OIDC_TOKEN_ENDPOINT`, `OIDC_JWKS_URL` | the Keycloak realm |
| `CLIENT_AUTH`, `CLIENT_KEY_PEM`, `CLIENT_KEY_ID`, `CLIENT_SECRET` | how this server authenticates there; a secret is refused in production and staging |
| `BANK_URL`, `BANK_SPIFFE_ID` | the bank agent (https in every environment) and the identity it must have |
| `SVID_CERT_FILE`, `SVID_KEY_FILE`, `SVID_BUNDLE_FILE` | kept fresh by spiffe-helper and reloaded when they change; old connection pools close after in-flight reads finish |

Registering a client: [docs/operations.md](../../docs/operations.md#registering-an-mcp-client-adr-d39).

## Layout

| Module | Responsibility |
|---|---|
| `app.py` | the endpoint, OAuth metadata, health, metrics |
| `auth.py` | the client's token |
| `protocol.py` | JSON-RPC and the protocol's header rules |
| `tools.py` | the tools, their scope and the words of the answer |
| `bank.py` | token exchange and the bank agent client |

Tests: `pip install -e '.[test]'`, then `pytest -q`, `ruff check .` and `mypy`.
