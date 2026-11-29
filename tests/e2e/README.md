# End-to-end tests

Runs the real gateway (Go), orchestrator (Python), bank agent (C#) and trust authority (Go) over SPIFFE mTLS against
real Postgres, NATS JetStream, OPA and Keycloak. Only systems we do not own are faked
(`world.py`: WhatsApp Graph API, Google OAuth + Gmail, the LLM API, the bank's VRP API, SMTP).
The test PKI generates the SPIFFE certificates locally; the journey exercises real mTLS and
peer checks, but does not deploy a SPIRE server or agents.

## Run

**Windows, Rancher Desktop (recommended):**

```powershell
./tests/e2e/rancher.ps1 -Full   # every service suite with real infrastructure, then the journey
./tests/e2e/rancher.ps1         # journey only
```

This builds `Dockerfile.runner`, starts Postgres, NATS, OPA and Keycloak on host networking,
runs the tests inside the runner container, copies logs to `artifacts/e2e/` and removes the
containers. Run it from PowerShell directly (piping it through `Tee-Object` turns build output on
stderr into terminating errors). From Git Bash, call the Linux script with path conversion off:

```sh
MSYS_NO_PATHCONV=1 rdctl shell -- sh /mnt/c/<path-to-repo>/tests/e2e/rancher.sh --full
```

**Linux, infrastructure already running:**

```sh
tests/e2e/run.sh && python3 tests/e2e/journey.py; tests/e2e/stop.sh   # or: make e2e
```

`run.sh` expects Postgres on `127.0.0.1:55432`, NATS (`-js`) on `54222`, OPA on `58181` loaded with
`policy/`, and Keycloak on `58080` with `admin/admin`.

## Files

| File | Purpose |
|---|---|
| `rancher.ps1` / `rancher.sh` | container launcher for Rancher Desktop (docker or nerdctl) |
| `full.sh` | all service suites with real infrastructure, then the journey |
| `run.sh` / `stop.sh` | start / stop the four services and the fakes |
| `journey.py` | the user journey and trust-layer checks with assertions |
| `world.py` | fakes for external APIs |
| `pki.py` | generates a throwaway SPIFFE trust domain and SVIDs |
| `kc_login.py` | drives the Keycloak login form (code + PKCE) |
| `Dockerfile.runner` / `Dockerfile.world` | runner image and fakes image |

All keys, certificates and passwords used here are generated per run or are test-only fixtures.

## The journey

The core stages below are supplemented by the delegation, revocation and operator-only evidence
checks in `journey.py`. See the [publication report](../../docs/publication-readiness.md) for
executed results; this list is not a current test-count assertion.

1. forged webhook signature → 401
2. unlinked number → link invite
3. Keycloak login (code + PKCE), verified phone must match → linked; callback single-use
4. Gmail connect (code + PKCE, verifier checked)
5. bill found; an injected "transfer ₹99,999" instruction in the email has no effect; approval prompt
6. Approve from another phone → ignored
7. Approve → bank receives exactly one VRP payment; `private_key_jwt` and detached JWS verified
8. WhatsApp and email confirmations; ES256 receipt verifies and binds the intent hash and approval
9. second tap and repeated request → still exactly one payment

## Troubleshooting

* **`name "mandate-e2e-…" is already used`** (nerdctl): an interrupted run can leave a stale name
  reservation. The launcher now releases stale names in the `mandate-e2e` namespace before and
  after each run, so this should not recur. It never touches containers without the
  `io.mandate.e2e=true` label.
* **`<service> not ready after 600s`**: the launcher waits for Postgres, NATS, OPA and Keycloak one
  at a time and prints the last log lines of the one that is not ready. Keycloak's first start on
  a cold VM is the slowest. Wait longer with `E2E_READY_TIMEOUT=900` (seconds), or give Rancher
  Desktop more memory/CPU.
* **`<service> container stopped`**: the service crashed during start-up; its log tail is printed
  and saved in `artifacts/e2e/`.
