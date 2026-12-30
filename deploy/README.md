# Deployment

| Path | Purpose |
|---|---|
| `keycloak/configure.py` | idempotent Keycloak 26 realm setup: clients, scopes, audience mappers, token exchange |
| `k8s/base/mcp.yaml` | the MCP server for other agents (ADR D39); its config is `mcp-server-config` in the production overlay |
| `k8s/base/` | Kubernetes manifests for the five services and the audit log monitor, SPIRE identities, NetworkPolicies, OTel collector |
| `k8s/overlays/production/` | production overlay; values marked `REPLACE_ME` must come from your secret manager |
| `compose/` | local stack (infrastructure + services, external APIs faked) for development |

## Keycloak

```sh
KC_URL=https://idp.example KC_ADMIN=admin KC_ADMIN_PASSWORD=... \
  python deploy/keycloak/configure.py \
    --redirect-uri https://agent.example/link/callback \
    --agent-jwks-url https://agent.example/.well-known/jwks.json
```

`--agent-secret` and `--dev-user` exist for development only; production uses `private_key_jwt`.
The MCP server and its clients are optional: `--mcp-jwks-url` and one `--mcp-client <client id>=<redirect URI>` per client
(docs/operations.md, "Registering an MCP client").

## Kubernetes

```sh
kustomize build --load-restrictor LoadRestrictionsNone deploy/k8s/overlays/production
# or: kubectl kustomize --load-restrictor LoadRestrictionsNone deploy/k8s/overlays/production
```

Needs Kubernetes 1.29 or later: the audit monitor's `spiffe-helper` is a native sidecar (an init container with
`restartPolicy: Always`), which older clusters do not run beside the job. Also SPIRE with its controller manager and
the SPIFFE CSI driver (trust domain `mandate.internal`), and a network plugin that enforces NetworkPolicies.

An operator Job (kill switch, reconciliation, evidence export) runs in the `mandate` namespace with the service account
`trust-operator` and the label `app.kubernetes.io/name: trust-operator`; its identity and its network access depend on both.

What the manifests provide: SPIFFE identities per service account (`ClusterSPIFFEID`), PDBs and
zone spreading, HPA on CPU (gateway, bank agent), KEDA on JetStream consumer lag (orchestrator),
default-deny NetworkPolicies, restricted pod security (non-root, read-only root FS, no
capabilities), secrets as projected files, migrations as Argo CD PreSync Jobs.

Production start-up refuses plaintext transport (ADR D33, docs/security.md). The overlay uses
`tls://` NATS URLs; provision, besides the secrets the manifests already name:
* `gateway-nats`, `orchestrator-nats`, `bank-agent-nats`, `trust-authority-nats`: key `creds`, the
  service's NATS credentials file.
* `gateway-whatsapp`: key `verify-token` next to `app-secret` and `access-token` (the webhook
  verify token is no longer a ConfigMap literal).
* `gateway-db`, `trust-authority-db`, `orchestrator-secrets`: `DATABASE_URL` /
  `MANDATE_DATABASE_URL` with `sslmode=verify-full` (and `sslrootcert` when the CA is not in the
  system store); `bank-agent-db`: `ConnectionStrings__Bank` with `SSL Mode=VerifyFull`.

No secret values live in these manifests. Provision them with External Secrets / KMS; see
`docs/operations.md` for key rotation and `docs/design.md` §11 for the topology.

## Compose

`compose/docker-compose.yml` runs Postgres, NATS, OPA, Keycloak, Jaeger, the fakes and the three
services. It expects keys, SVIDs and env files in `compose/.state/` (git-ignored), generated with
`tests/e2e/pki.py` and `openssl` as in `tests/e2e/run.sh`. The `dev`/`admin` passwords in the
compose file are for local containers only.
