# Common tasks. Integration tests read MANDATE_TEST_* variables (see docs/testing.md).
# PYTHON must be an absolute path when overridden: recipes cd into service directories.
PYTHON ?= python3
# Go builds each module on its own go.mod/go.sum (as CI and the Docker images do); go.work is for editors.
export GOWORK := off

.PHONY: lint audit test policy libs-go gateway trust bank orchestrator mcp contracts delegation-vectors delegation-diff mandate-verify audit-monitor alerts e2e demo k8s vectors

test: policy libs-go gateway trust bank orchestrator mcp contracts delegation-diff mandate-verify audit-monitor

# Static checks (CI job "lint"): ruff for all Python, golangci-lint for every Go module, dotnet format;
# mypy for the orchestrator and the MCP server (their own CI jobs, which have the dependencies installed).
GO_MODULES := libs/go services/trust-go services/gateway-go
lint:
	$(PYTHON) -m ruff check .
	cd services/orchestrator-py && $(PYTHON) -m mypy
	cd services/mcp-py && $(PYTHON) -m mypy
	for m in $(GO_MODULES); do (cd $$m && golangci-lint run --config $(CURDIR)/.golangci.yml ./...) || exit 1; done
	cd services/bank-agent-cs && dotnet format --verify-no-changes tests/Mandate.Bank.Tests/Mandate.Bank.Tests.csproj

# Dependency vulnerability scans (CI job "security").
audit:
	for m in $(GO_MODULES); do (cd $$m && govulncheck ./...) || exit 1; done
	cd services/orchestrator-py && $(PYTHON) -m pip_audit .
	cd services/mcp-py && $(PYTHON) -m pip_audit .
	cd services/bank-agent-cs && dotnet list tests/Mandate.Bank.Tests package --vulnerable --include-transitive

vectors:
	$(PYTHON) contracts/tools/gen_vectors.py

policy:
	$(PYTHON) tools/build_policy_bundle.py --check
	$(PYTHON) -m unittest discover -s tools -p test_build_policy_bundle.py
	$(PYTHON) -m unittest discover -s tools -p test_network_policies.py
	$(PYTHON) -m unittest discover -s tools -p test_k8s_overlays.py
	opa fmt --fail policy && opa check --strict policy/payments.rego policy/payments_test.rego
	opa test -v --coverage --threshold 95 policy/payments.rego policy/payments_test.rego

libs-go:
	cd libs/go && go vet ./... && go test -race -count=1 ./...

gateway:
	cd services/gateway-go && go vet ./... && go test -race -count=1 ./...

trust:
	cd services/trust-go && go vet ./... && go test -race -count=1 ./...

bank:
	cd services/bank-agent-cs && dotnet run --project tests/Mandate.Bank.Tests

orchestrator:
	cd services/orchestrator-py && $(PYTHON) -m pytest -q

mcp:
	cd services/mcp-py && $(PYTHON) -m pytest -q

delegation-vectors:
	$(PYTHON) contracts/tools/validate_delegation_vectors.py
	$(PYTHON) contracts/tools/validate_delegation_vectors.py --mutations

delegation-diff:
	$(PYTHON) contracts/tools/delegation_diff.py

mandate-verify:
	$(PYTHON) -m unittest discover -s tools/mandate-verify

audit-monitor:
	$(PYTHON) -m unittest discover -s tools/audit-monitor

# Alert rules, tested with promtool. PROMTOOL=promtool uses a local one instead of the container.
PROMTOOL ?= docker run --rm -v "$(CURDIR)/deploy/k8s/alerts:/a" -w /a --entrypoint promtool prom/prometheus:v3.5.0
alerts:
	cd deploy/k8s/alerts && sed '1,/^spec:/d; s/^  //' audit-monitor.yaml > .rules.yaml && $(PROMTOOL) test rules audit-monitor.test.yaml

# Rogue-agent containment demo (docs/demo.md): fresh stack, the bill is paid, then the attack.
demo:
	tests/e2e/run.sh && JOURNEY_SKIP_TRUST_STEPS=1 $(PYTHON) tests/e2e/journey.py && $(PYTHON) tests/e2e/demo_rogue_agent.py && $(PYTHON) tests/e2e/demo_hostile_custodian.py; \
	  s=$$?; tests/e2e/stop.sh; exit $$s

contracts: delegation-vectors
	$(PYTHON) contracts/tools/validate_samples.py gateway-message_received gateway-approval_decided \
	  bank-payment_accepted bank-payment_settled bank-payment_unresolved bank-payment_rejected trust-trust_revoked
	$(PYTHON) contracts/tools/validate_trust_samples.py
	$(PYTHON) contracts/tools/gen_merkle_vectors.py --check

e2e:
	tests/e2e/run.sh && $(PYTHON) tests/e2e/journey.py; s=$$?; tests/e2e/stop.sh; exit $$s

k8s:
	kustomize build --load-restrictor LoadRestrictionsNone deploy/k8s/overlays/production
