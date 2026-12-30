# Security policy

Mandate moves money on a user's behalf, so security reports are taken seriously.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability. Report it privately through
GitHub's [private vulnerability reporting](../../security/advisories/new) for this repository.

Include what you can of:

- the affected service (`gateway-go`, `orchestrator-py`, `bank-agent-cs`, `trust-go`, `mcp-py`, policy, deploy) and commit;
- steps to reproduce or a proof of concept;
- the impact you expect (for example, an unapproved payment, a payee substitution, token misuse).

You can expect an acknowledgement within 5 working days and a fix or mitigation plan within 30 days
for confirmed issues. Please allow time for a fix before disclosing publicly.

## Scope

In scope: the code in this repository, its CI workflow and the deployment manifests.
Out of scope: third-party services (WhatsApp, Gmail, banks, Keycloak) and findings that only
affect the deliberately insecure test fixtures in `tests/e2e/` (fake keys, dev SVIDs, fake APIs).

The threat model and known residual risks are in [docs/security.md](docs/security.md).

## Supported versions

Only the latest commit on `main` receives security fixes.
