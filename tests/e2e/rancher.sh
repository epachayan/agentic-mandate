#!/bin/sh
# Run with: rdctl shell -- sh /mnt/c/<path-to-repo>/tests/e2e/rancher.sh [--full|--e2e|--demo]
# (or tests/e2e/rancher.ps1 [-Full] from Windows)
# Uses Rancher's active Linux container engine, including when the Windows proxy is unavailable.
set -eu
mode=${1:---e2e}
case "$mode" in --full|--e2e|--demo) ;; *) echo "Usage: $0 [--full|--e2e|--demo]"; exit 2 ;; esac
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
if docker info >/dev/null 2>&1; then
  runtime=docker
elif nerdctl info >/dev/null 2>&1; then
  runtime=nerdctl
else
  echo 'No ready container engine in Rancher Desktop. Wait for startup to finish.'
  exit 1
fi
ctr() {
  if [ "$runtime" = nerdctl ]; then
    nerdctl --namespace mandate-e2e "$@"
  else
    docker "$@"
  fi
}
echo "Using Rancher container engine: $runtime"
mkdir -p artifacts/e2e
names="mandate-e2e-runner mandate-e2e-keycloak mandate-e2e-opa mandate-e2e-nats mandate-e2e-postgres"
# nerdctl can keep a name reserved after its container is gone (for example after an
# interrupted run), and `run` then fails with "name-store error ... already used".
# The mandate-e2e namespace belongs to this script, so stale entries there are safe to drop.
release_stale_name() {
  [ "$runtime" = nerdctl ] || return 0
  for entry in /var/lib/nerdctl/*/names/mandate-e2e/"$1"; do
    [ -e "$entry" ] || continue
    echo "Releasing stale nerdctl name $1"
    rm -f "$entry"
  done
}
release() {
  name=$1
  if ctr inspect "$name" >/dev/null 2>&1; then
    label=$(ctr inspect -f '{{index .Config.Labels "io.mandate.e2e"}}' "$name")
    [ "$label" = true ] || { echo "Refusing to replace unrelated container $name"; exit 1; }
    ctr rm -fv "$name" >/dev/null 2>&1 || true
  fi
  ctr inspect "$name" >/dev/null 2>&1 || release_stale_name "$name"
}
for name in $names; do release "$name"; done
cleanup() {
  result=$?
  trap - EXIT
  ctr cp mandate-e2e-runner:/tmp/e2e/. artifacts/e2e/ 2>/dev/null || true
  for name in $names; do
    ctr logs "$name" > "artifacts/e2e/$name.log" 2>&1 || true
    ctr rm -fv "$name" >/dev/null 2>&1 || true
    ctr inspect "$name" >/dev/null 2>&1 || release_stale_name "$name"
  done
  echo "E2E exit code: $result. Logs: artifacts/e2e/"
  exit "$result"
}
trap cleanup EXIT
ctr build --progress=plain -f tests/e2e/Dockerfile.runner -t mandate-e2e-runner:local .
ctr run -d --name mandate-e2e-postgres --label io.mandate.e2e=true --network host \
  -e POSTGRES_HOST_AUTH_METHOD=trust postgres:16 -p 55432
ctr run -d --name mandate-e2e-nats --label io.mandate.e2e=true --network host \
  nats:2.12-alpine -js -p 54222 -m 58222
ctr run -d --name mandate-e2e-opa --label io.mandate.e2e=true --network host \
  -w /work/policy/release --entrypoint opa mandate-e2e-runner:local run --server --addr=127.0.0.1:58181 \
  --bundle mandate
ctr run -d --name mandate-e2e-keycloak --label io.mandate.e2e=true --network host \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:26.4.2 start-dev --http-port=58080
# Wait for each service separately so a failure names the culprit. Keycloak's first
# start can take several minutes on a cold VM; override with E2E_READY_TIMEOUT (seconds).
timeout=${E2E_READY_TIMEOUT:-600}
deadline=$(( $(date +%s) + timeout ))
wait_for() {
  service=$1 container=$2; shift 2
  printf 'Waiting for %s' "$service"
  until "$@" >/dev/null 2>&1; do
    if [ "$(ctr inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" != true ]; then
      echo; echo "$service container stopped. Last log lines:"; ctr logs --tail 40 "$container" 2>&1 || true
      exit 1
    fi
    if [ "$(date +%s)" -ge "$deadline" ]; then
      echo; echo "$service not ready after ${timeout}s (set E2E_READY_TIMEOUT to wait longer). Last log lines:"
      ctr logs --tail 40 "$container" 2>&1 || true
      exit 1
    fi
    printf .; sleep 2
  done
  echo ' ready'
}
wait_for postgres mandate-e2e-postgres ctr exec mandate-e2e-postgres pg_isready -U postgres -p 55432
wait_for nats mandate-e2e-nats curl -fsS 'http://127.0.0.1:58222/healthz?js-enabled-only=true'
wait_for opa mandate-e2e-opa curl -fsS http://127.0.0.1:58181/health
wait_for keycloak mandate-e2e-keycloak curl -fsS http://127.0.0.1:58080/realms/master
if [ "$mode" = --full ]; then
  ctr run --name mandate-e2e-runner --label io.mandate.e2e=true --network host \
    mandate-e2e-runner:local bash tests/e2e/full.sh
elif [ "$mode" = --demo ]; then
  ctr run --name mandate-e2e-runner --label io.mandate.e2e=true --network host mandate-e2e-runner:local \
    bash -c "trap 'bash tests/e2e/stop.sh' EXIT; bash tests/e2e/run.sh && JOURNEY_SKIP_TRUST_STEPS=1 python tests/e2e/journey.py && python tests/e2e/demo_rogue_agent.py && python tests/e2e/demo_hostile_custodian.py"
else
  ctr run --name mandate-e2e-runner --label io.mandate.e2e=true --network host mandate-e2e-runner:local
fi
