# Mandate orchestrator

Python service that turns a WhatsApp request into an approved, settled payment using LangGraph.
Requires Python 3.12 or newer.

Install for development with `python -m pip install -e '.[test]'`, run tests with
`python -m pytest -q`, and build distributions with `python -m build` (requires `build`).

The installed command is `mandate-orchestrator serve` (or `mandate-orchestrator migrate`).
Running it requires configuration for Postgres, NATS, identity and the other Mandate services;
see the repository README and `docs/` for the full system setup and integration tests.

## Layout

| Module | Responsibility |
|---|---|
| `app.py` | FastAPI app and lifespan wiring (clients, consumer, graph) |
| `graph/builder.py` | the LangGraph `StateGraph`: nodes, edges, retry policy |
| `graph/nodes.py` | one function per step (understand, find_bill, choose_payee, evaluate, approval, submit, settlement, reply) |
| `graph/state.py` | `RunState` and the typed `Deps` every node receives |
| `graph/notifications.py` | `send_notification` and the refused-reply counter (ADR D24) |
| `graph/messages.py` | replies shared by several nodes |
| `graph/delegation.py` | run and payment agent certificates, renewal, revocation (contracts/delegation.md) |
| `graph/rules.py` | deterministic rules: amounts printed as money, currency from the amount text, payee matching, sender domain (only under the public suffixes in `MANDATE_AUTOPAY_SENDER_SUFFIXES`, ADR D34), references, the fixed delegation scope table |
| `events/` | JetStream consumers and the event dispatcher (start or resume a run) |
| `clients/` | `ServiceClient` (SPIFFE mTLS, retries; `SvidFiles` loads a renewed certificate without a restart and retires the old connection pool after in-flight calls finish) and the typed `Gateway`, `Bank` and `TrustAuthority` clients |
| `security/` | token exchange, account linking, the credential keyring |
| `llm.py` | the `Brain` protocol and its LangChain + Anthropic implementation (extraction only; it never decides); `prompt_descriptor.json` is the archived prompt it hashes: after a deliberate prompt change run `python -m tests.write_prompt_descriptor` (ADR D36) |

Checks: `ruff check .` and `mypy` (both run in CI) and `pytest -q`.
