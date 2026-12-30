#!/usr/bin/env bash
# All service suites with real infrastructure, then the complete user journey.
set -euo pipefail
cd /work
W=${E2E_DIR:-/tmp/e2e}
export E2E_DIR="$W"
mkdir -p "$W/logs"
trap 'bash tests/e2e/stop.sh' EXIT
for db in gateway_test bank_test orch_test; do
  psql postgres://postgres@127.0.0.1:55432/postgres -v ON_ERROR_STOP=1 \
    -c "CREATE DATABASE $db"
done
export MANDATE_TEST_PG_DSN='postgres://postgres@127.0.0.1:55432/gateway_test?sslmode=disable'
export MANDATE_TEST_NATS_URL='nats://127.0.0.1:54222'
export MANDATE_TEST_PG='Host=127.0.0.1;Port=55432;Username=postgres;Database=bank_test'
export MANDATE_TEST_OPA_URL='http://127.0.0.1:58181/'
export MANDATE_TEST_PG_URL='postgresql://postgres@127.0.0.1:55432/orch_test'
failed=0
: > "$W/suites.tsv"
suite() {
  local name=$1
  shift
  echo "==> full suite: $name"
  if ("$@") 2>&1 | tee "$W/logs/$name.log"; then
    printf '%s\tPASS\n' "$name" >> "$W/suites.tsv"
  else
    printf '%s\tFAIL\n' "$name" >> "$W/suites.tsv"
    failed=1
  fi
}
suite policy bash -c 'opa fmt --fail --list policy && opa check --strict policy/payments.rego policy/payments_test.rego && opa test -v policy/payments.rego policy/payments_test.rego && opa test --coverage --threshold 95 policy/payments.rego policy/payments_test.rego > "$E2E_DIR/policy-coverage.json"'
suite gateway bash -c 'cd services/gateway-go && go vet ./... && go test -race -count=1 -v ./...'
suite trust bash -c 'cd services/trust-go && go vet ./... && go test -race -count=1 -v ./...'
suite bank bash -c 'dotnet build -c Release --nologo services/bank-agent-cs/tests/Mandate.Bank.Tests && dotnet run -c Release --no-build --project services/bank-agent-cs/tests/Mandate.Bank.Tests'
suite orchestrator python -m pytest -q --junitxml="$W/orchestrator-tests.xml" services/orchestrator-py/tests
suite mcp bash -c 'cd services/mcp-py && python -m pytest -q'
suite contracts bash -c 'python contracts/tools/validate_delegation_vectors.py && python contracts/tools/validate_delegation_vectors.py --mutations && python contracts/tools/validate_samples.py gateway-message_received gateway-approval_decided bank-payment_accepted bank-payment_settled bank-payment_unresolved bank-payment_rejected trust-trust_revoked && python contracts/tools/validate_trust_samples.py && python contracts/tools/gen_merkle_vectors.py --check'
suite delegation-diff python contracts/tools/delegation_diff.py
suite mandate-verify python -m unittest discover -s tools/mandate-verify -v
suite audit-monitor python -m unittest discover -s tools/audit-monitor -v
suite journey bash -c 'bash tests/e2e/run.sh && python tests/e2e/journey.py'
suite demo bash -c 'bash tests/e2e/stop.sh; bash tests/e2e/run.sh && JOURNEY_SKIP_TRUST_STEPS=1 python tests/e2e/journey.py && python tests/e2e/demo_rogue_agent.py && python tests/e2e/demo_hostile_custodian.py'
echo '==> full suite results'
cat "$W/suites.tsv"
exit "$failed"
