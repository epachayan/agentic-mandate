# Roadmap

What is planned next, in rough order. Each item names why it matters and what done means. The
residual risks behind several items are in [security.md](security.md) and
[trust-layer/REPORT.md](trust-layer/REPORT.md).

## Standards alignment (one branch, behaviour-changing)

These were kept out of the structural refactor (ADR D29) so that it stayed a pure refactor.

| Item | Why | Done when |
|---|---|---|
| C2SP signed-note checkpoints for the audit log | interoperate with transparency-log tooling and witnesses instead of a project-specific JWS checkpoint | the trust authority serves C2SP checkpoints; `tools/mandate-verify` and the bank verify them; contracts/evidence.md has a version 3 |
| RFC 8785 (JCS) hashing of audit entries | the entry hash should not depend on one implementation's JSON encoding | entry hashes use JCS; Merkle vectors regenerated; an ADR records the migration of existing logs |
| Token-based delegation as an alternative header | many deployments carry delegation in OAuth tokens (RFC 8693 actor claims) rather than X.509 | a decision record compares the two; if adopted, golden vectors for both and the differential test covers both |

## Operations

| Item | Why | Done when |
|---|---|---|
| A deployed audit log monitor | a consistency proof only helps if someone keeps signed tree heads and checks them (docs/operations.md) | a scheduled job stores tree heads and runs `mandate_verify.py consistency`; an alert fires on failure |
| Online intermediate key in a KMS or HSM | the trust authority's `Signer` reads a file today | a KMS-backed `ca.Signer`, with the file signer kept for dev |
| Per-run proof of possession (ADR D19 residual risk) | every run shares the orchestrator's SVID | a decision record and, if adopted, per-run keys bound in the run certificate |

## Before the repository is made public

- CI green on main, including the e2e job.
- Secret scanning and push protection on; main protected (pull requests, required checks).
- Dependabot enabled for Go, Python, .NET, Docker and GitHub Actions.
- Read README.md and docs/trust-layer/REPORT.md as an outside reader would.
