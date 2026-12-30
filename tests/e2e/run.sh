#!/usr/bin/env bash
# End-to-end run: real gateway (Go), orchestrator (Python), bank agent (C#) over SPIFFE mTLS, with
# real Postgres, NATS JetStream, OPA and Keycloak; external APIs are the fakes in world.py.
#
# Expects these already running (CI starts them as service containers; see docs/testing.md):
#   Postgres  PG_URL (default postgres://postgres@127.0.0.1:55432)
#   NATS -js  nats://127.0.0.1:54222
#   OPA       http://127.0.0.1:58181 loaded with policy/release/mandate
#   Keycloak  http://127.0.0.1:58080, admin/admin
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
W=${E2E_DIR:-/tmp/e2e}
PY=${PYTHON:-python3}
PG=${PG_URL:-postgres://postgres@127.0.0.1:55432}
# Trust authority ports: one place, below every ephemeral range (Linux/WSL 32768+, Windows 49152+).
TRUST_HEALTH_PORT=${TRUST_HEALTH_PORT:-28301}
TRUST_INTERNAL_PORT=${TRUST_INTERNAL_PORT:-28302}
TRUST_URL=https://127.0.0.1:$TRUST_INTERNAL_PORT
ORCH_ID=spiffe://mandate.internal/ns/mandate/sa/orchestrator
mkdir -p "$W/keys" "$W/logs"

echo "==> databases"
for db in e2e_gateway e2e_bank e2e_orch e2e_trust; do
  psql "$PG/postgres" -qc "DROP DATABASE IF EXISTS $db WITH (FORCE)" -c "CREATE DATABASE $db"
done

echo "==> keys and SVIDs"
"$PY" "$ROOT/tests/e2e/pki.py" "$W/pki" >/dev/null
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out "$W/keys/approval.pem"
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out "$W/keys/receipt.pem"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$W/keys/obseal.pem" 2>/dev/null
openssl pkey -in "$W/keys/obseal.pem" -pubout -out "$W/keys/obseal.pub.pem"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$W/keys/aspsp.pem" 2>/dev/null
"$PY" - "$W/keys/aspsp.pem" > "$W/keys/aspsp-jwks.json" <<'PYTHON'
import json, sys, jwt
from cryptography.hazmat.primitives import serialization
key = serialization.load_pem_private_key(open(sys.argv[1], "rb").read(), None).public_key()
print(json.dumps({"keys": [{**jwt.algorithms.RSAAlgorithm.to_jwk(key, as_dict=True), "use": "sig", "kid": "aspsp-1", "key_ops": ["verify"]}]}))
PYTHON
KEK=$(head -c 32 /dev/urandom | base64)
TICKET_KEY=$(head -c 32 /dev/urandom | base64)

echo "==> realm"
KC_URL=http://127.0.0.1:58080 KC_ADMIN=admin KC_ADMIN_PASSWORD=admin "$PY" "$ROOT/deploy/keycloak/configure.py" \
  --redirect-uri http://127.0.0.1:58090/link/callback --agent-secret e2e-secret \
  --dev-user "nitin:Passw0rd!:+919800000001:nitin@example.com" --operator-secret e2e-operator-secret \
  --mcp-secret e2e-mcp-secret --mcp-client e2e-mcp-client=http://127.0.0.1:58099/callback >/dev/null
# e2e only: a probe client the journey uses to act as a compromised orchestrator (tests/e2e/kc_probe.py).
KC_URL=http://127.0.0.1:58080 KC_ADMIN=admin KC_ADMIN_PASSWORD=admin "$PY" "$ROOT/tests/e2e/kc_probe.py" >/dev/null
SUB=$(curl -s -X POST http://127.0.0.1:58080/realms/master/protocol/openid-connect/token -d grant_type=password -d client_id=admin-cli -d username=admin -d password=admin \
  | "$PY" -c 'import sys,json;print(json.load(sys.stdin)["access_token"])' \
  | xargs -I{} curl -s -H "Authorization: Bearer {}" "http://127.0.0.1:58080/admin/realms/mandate/users?username=nitin&exact=true" \
  | "$PY" -c 'import sys,json;print(json.load(sys.stdin)[0]["id"])')
echo "    user sub $SUB"
echo "$SUB" > "$W/sub"

echo "==> fresh stream"
"$PY" -c "import asyncio,nats
async def m():
  nc=await nats.connect(\"nats://127.0.0.1:54222\"); js=nc.jetstream()
  try: await js.delete_stream(\"MANDATE\")
  except Exception: pass
  await nc.close()
asyncio.run(m())"

echo "==> outside world (fakes)"
"$PY" "$ROOT/tests/e2e/world.py" "$W/keys/obseal.pub.pem" "$W/keys/aspsp.pem" > "$W/logs/world.log" 2>&1 &
echo $! > "$W/pids"

KC=http://127.0.0.1:58080/realms/mandate
echo "==> trust authority"
(cd "$ROOT/services/trust-go" && go build -o "$W/trust" ./cmd/trust)
TD=$W/pki/delegation
TRUST_ENV_VARS=(TRUST_ENV=dev HEALTH_ADDR=127.0.0.1:$TRUST_HEALTH_PORT INTERNAL_ADDR=127.0.0.1:$TRUST_INTERNAL_PORT
  DATABASE_URL="$PG/e2e_trust?sslmode=disable" NATS_URL=nats://127.0.0.1:54222
  OIDC_ISSUER=$KC OIDC_JWKS_URL=$KC/protocol/openid-connect/certs ALLOWED_AGENTS=mandate-agent,mandate-operator
  SVID_MODE=files SVID_CERT_FILE=$W/pki/trust-authority/svid.pem SVID_KEY_FILE=$W/pki/trust-authority/svid_key.pem
  SVID_BUNDLE_FILE=$W/pki/trust-authority/bundle.pem
  ALLOWED_CALLERS=$ORCH_ID,spiffe://mandate.internal/ns/mandate/sa/bank-agent,spiffe://mandate.internal/ns/mandate/sa/gateway,spiffe://mandate.internal/ns/mandate/sa/trust-operator,spiffe://mandate.internal/ns/mandate/sa/audit-monitor
  ISSUER_IDS=$ORCH_ID OPERATOR_IDS=spiffe://mandate.internal/ns/mandate/sa/trust-operator MONITOR_IDS=spiffe://mandate.internal/ns/mandate/sa/audit-monitor
  "WORKLOAD_SCOPES=$ORCH_ID=approvals:request mail:read notify:send payees:read payments:initiate"
  INTERMEDIATE_CERT_FILE=$TD/intermediate.pem INTERMEDIATE_KEY_FILE=$TD/intermediate_key.pem
  TRUST_BUNDLE_FILE=$TD/bundle.pem SIGNING_KEY_FILE=$TD/signing_key.pem)
env "${TRUST_ENV_VARS[@]}" "$W/trust" migrate
env "${TRUST_ENV_VARS[@]}" "$W/trust" serve > "$W/logs/trust.log" 2>&1 &
echo $! >> "$W/pids"

echo "==> gateway"
(cd "$ROOT/services/gateway-go" && go build -o "$W/gateway" ./cmd/gateway)
env MANDATE_ENV=dev PUBLIC_ADDR=127.0.0.1:58101 INTERNAL_ADDR=127.0.0.1:58102 \
  DATABASE_URL="$PG/e2e_gateway?sslmode=disable" NATS_URL=nats://127.0.0.1:54222 NATS_STREAM_REPLICAS=1 \
  OIDC_ISSUER=$KC OIDC_JWKS_URL=$KC/protocol/openid-connect/certs \
  SVID_MODE=files SVID_CERT_FILE=$W/pki/gateway/svid.pem SVID_KEY_FILE=$W/pki/gateway/svid_key.pem SVID_BUNDLE_FILE=$W/pki/gateway/bundle.pem \
  ALLOWED_CALLER_IDS=spiffe://mandate.internal/ns/mandate/sa/orchestrator,spiffe://mandate.internal/ns/mandate/sa/bank-agent \
  WHATSAPP_APP_SECRET=e2e-app-secret WHATSAPP_VERIFY_TOKEN=e2e-verify WHATSAPP_ACCESS_TOKEN=wa-system-token WHATSAPP_PHONE_NUMBER_ID=PNID \
  WHATSAPP_GRAPH_BASE_URL=http://127.0.0.1:59000/graph \
  APPROVAL_SIGNING_KEY_FILE=$W/keys/approval.pem CREDENTIAL_KEKS="k1:$KEK" CREDENTIAL_KEK_ACTIVE=k1 \
  GOOGLE_CLIENT_ID=g-client GOOGLE_CLIENT_SECRET=g-secret GOOGLE_REDIRECT_URL=http://127.0.0.1:58101/oauth/google/callback \
  GOOGLE_AUTH_URL=http://127.0.0.1:59000/google/auth GOOGLE_TOKEN_URL=http://127.0.0.1:59000/google/token GMAIL_API_BASE=http://127.0.0.1:59000/google \
  SMTP_ADDR=127.0.0.1:59025 SMTP_FROM="Mandate <no-reply@mandate.example>" SMTP_ALLOW_PLAINTEXT=true \
  LINK_BASE_URL=http://127.0.0.1:58090/link/ \
  DELEGATION_MODE=enforce DELEGATION_TRUST_BUNDLE_FILE=$TD/bundle.pem DELEGATION_REVOCATION_URL=$TRUST_URL/v1/revocations \
  "$W/gateway" > "$W/logs/gateway.log" 2>&1 &
echo $! >> "$W/pids"

echo "==> bank agent"
BANK_DLL="$ROOT/services/bank-agent-cs/src/Mandate.Bank.Api/bin/Debug/net10.0/Mandate.Bank.Api.dll"
(cd "$ROOT/services/bank-agent-cs" && dotnet build src/Mandate.Bank.Api -nologo -v q >/dev/null)
cat > "$W/registry.json" <<JSON
{"payees":[{"subject":"$SUB","payee_id":"payee-bescom","display_name":"BESCOM","scheme_name":"IN.IFSC.ACCOUNT",
            "identification":"HDFC0000001:50100012341234","status":"active","aliases":["bescom","bangalore electricity"],"category":"utility"}],
 "mandates":[{"subject":"$SUB","mandate_id":"vrp-consent-1","status":"authorised","currency":"INR","max_individual_minor":1000000,
              "period_limit_minor":5000000,"period_type":"Month","valid_to":null,"debtor_account_ref":"debtor-1",
              "initiation":{"DebtorAccount":{"SchemeName":"IN.IFSC.ACCOUNT","Identification":"ICIC0000002:000401234567"}}}]}
JSON
BANK_ENV=(ASPNETCORE_ENVIRONMENT=Development ConnectionStrings__Bank="Host=127.0.0.1;Port=55432;Username=postgres;Database=e2e_bank"
  Bank__Issuer=$KC Bank__HealthUrl=http://127.0.0.1:58201 Bank__InternalUrl=https://127.0.0.1:58202
  Bank__SvidMode=files Bank__SvidCertFile=$W/pki/bank-agent/svid.pem Bank__SvidKeyFile=$W/pki/bank-agent/svid_key.pem Bank__SvidBundleFile=$W/pki/bank-agent/bundle.pem
  Bank__GatewayJwksUrl=https://127.0.0.1:58102/.well-known/jwks.json Bank__ReceiptSigningKeyFile=$W/keys/receipt.pem
  Bank__OpaUrl=http://127.0.0.1:58181/ Bank__NatsUrl=nats://127.0.0.1:54222
  Bank__ExpectedPolicyHash=$(sed -n 's/^Bank__ExpectedPolicyHash=//p' "$ROOT/policy/release/bank.env")
  Bank__ExpectedOpaVersion=1.10.1 Bank__PolicyInventoryFile=$ROOT/policy/release/inventory.json
  Bank__VrpApiBase=http://127.0.0.1:59000/aspsp/open-banking/v3.1/pisp/ Bank__VrpTokenEndpoint=http://127.0.0.1:59000/aspsp/as/token
  Bank__VrpClientId=tpp-client Bank__VrpTokenAudience=https://aspsp.example Bank__VrpSigningKeyFile=$W/keys/obseal.pem
  Bank__VrpSigningKeyId=obseal-1 Bank__VrpJwsIssuer=0015800001041RE/tpp-client
  Bank__VrpResponseJwksFile=$W/keys/aspsp-jwks.json Bank__VrpResponseIssuer=0015800001041RHAAY Bank__VrpRequireSignedResponses=true
  Bank__StatusReaderIds__0=spiffe://mandate.internal/ns/mandate/sa/mcp-server
  DELEGATION_MODE=enforce DELEGATION_TRUST_BUNDLE_FILE=$TD/bundle.pem DELEGATION_REVOCATION_URL=$TRUST_URL/v1/revocations)
env "${BANK_ENV[@]}" dotnet "$BANK_DLL" import-registry "$W/registry.json"
env "${BANK_ENV[@]}" dotnet "$BANK_DLL" > "$W/logs/bank.log" 2>&1 &
echo $! >> "$W/pids"

echo "==> orchestrator"
env MANDATE_ENV=dev MANDATE_HTTP_HOST=127.0.0.1 MANDATE_HTTP_PORT=58090 \
  MANDATE_DATABASE_URL="postgresql://postgres@127.0.0.1:55432/e2e_orch" MANDATE_NATS_URL=nats://127.0.0.1:54222 \
  MANDATE_OIDC_ISSUER=$KC MANDATE_OIDC_TOKEN_ENDPOINT=$KC/protocol/openid-connect/token \
  MANDATE_OIDC_AUTHORIZE_ENDPOINT=$KC/protocol/openid-connect/auth MANDATE_OIDC_JWKS_URL=$KC/protocol/openid-connect/certs \
  MANDATE_CLIENT_AUTH=client_secret_basic MANDATE_CLIENT_SECRET=e2e-secret \
  MANDATE_LINK_REDIRECT_URI=http://127.0.0.1:58090/link/callback MANDATE_PUBLIC_BASE_URL=http://127.0.0.1:58090 \
  MANDATE_LINK_TICKET_KEY="$TICKET_KEY" MANDATE_VAULT_KEYS="k1:$KEK" MANDATE_VAULT_ACTIVE=k1 \
  MANDATE_GATEWAY_URL=https://127.0.0.1:58102 MANDATE_BANK_URL=https://127.0.0.1:58202 MANDATE_SVID_MODE=files \
  MANDATE_SVID_CERT_FILE=$W/pki/orchestrator/svid.pem MANDATE_SVID_KEY_FILE=$W/pki/orchestrator/svid_key.pem MANDATE_SVID_BUNDLE_FILE=$W/pki/orchestrator/bundle.pem \
  MANDATE_LLM_BASE_URL=http://127.0.0.1:59000/anthropic ANTHROPIC_API_KEY=e2e-not-a-real-key \
  DELEGATION_MODE=enforce MANDATE_TRUST_URL=$TRUST_URL \
  MANDATE_AUTOPAY_SENDER_SUFFIXES=in,co.in,com,example \
  PYTHONPATH="$ROOT/services/orchestrator-py/src" "$PY" -m mandate_orchestrator serve > "$W/logs/orchestrator.log" 2>&1 &
echo $! >> "$W/pids"

echo "==> MCP server"
env MANDATE_MCP_ENV=dev MANDATE_MCP_HTTP_HOST=127.0.0.1 MANDATE_MCP_HTTP_PORT=58095 MANDATE_MCP_RESOURCE_URL=http://127.0.0.1:58095/mcp \
  MANDATE_MCP_ALLOWED_CLIENTS=e2e-mcp-client MANDATE_MCP_OIDC_ISSUER=$KC MANDATE_MCP_OIDC_TOKEN_ENDPOINT=$KC/protocol/openid-connect/token \
  MANDATE_MCP_OIDC_JWKS_URL=$KC/protocol/openid-connect/certs MANDATE_MCP_CLIENT_AUTH=client_secret_basic MANDATE_MCP_CLIENT_SECRET=e2e-mcp-secret \
  MANDATE_MCP_BANK_URL=https://127.0.0.1:58202 MANDATE_MCP_SVID_CERT_FILE=$W/pki/mcp-server/svid.pem \
  MANDATE_MCP_SVID_KEY_FILE=$W/pki/mcp-server/svid_key.pem MANDATE_MCP_SVID_BUNDLE_FILE=$W/pki/mcp-server/bundle.pem \
  PYTHONPATH="$ROOT/services/mcp-py/src" "$PY" -m mandate_mcp > "$W/logs/mcp.log" 2>&1 &
echo $! >> "$W/pids"

echo "==> waiting for readiness"
for url in http://127.0.0.1:59000/_inspect http://127.0.0.1:$TRUST_HEALTH_PORT/readyz http://127.0.0.1:58101/readyz http://127.0.0.1:58201/readyz http://127.0.0.1:58090/readyz http://127.0.0.1:58095/readyz; do
  for i in $(seq 1 60); do curl -sf -o /dev/null "$url" && break; sleep 1; [ "$i" = 60 ] && { echo "not ready: $url"; exit 1; }; done
done
echo "==> all services ready"
