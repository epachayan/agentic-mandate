"""Journey steps for the MCP server (ADR D39): another agent signs the user in, asks about the payment, and can do nothing else."""

from __future__ import annotations

import base64
import hashlib
import os
import pathlib
import secrets
from urllib.parse import urlencode

import httpx
import jwt
from kc_login import code_from, follow_login

from mandate_orchestrator.clients.base import spiffe_context

MCP = "http://127.0.0.1:58095/mcp"
BANK = "https://127.0.0.1:58202"
W = pathlib.Path(os.environ.get("E2E_DIR", "/tmp/e2e"))
VERSION = "2026-07-28"
CALLBACK = "http://127.0.0.1:58099/callback"


def _post(token: str | None, method: str, name: str | None = None, arguments: dict | None = None) -> httpx.Response:
    params: dict = {"_meta": {"io.modelcontextprotocol/protocolVersion": VERSION, "io.modelcontextprotocol/clientCapabilities": {}}}
    headers = {"MCP-Protocol-Version": VERSION, "Mcp-Method": method, "Accept": "application/json, text/event-stream"}
    if name is not None:
        params |= {"name": name, "arguments": arguments or {}}
        headers["Mcp-Name"] = name
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.post(MCP, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, headers=headers, timeout=20)


def _sign_in(scope: str) -> str:
    """What an MCP client does after a 401: resource metadata, authorization server metadata, code + PKCE."""
    refused = _post(None, "tools/list")
    assert refused.status_code == 401, refused.text
    where = refused.headers["www-authenticate"].split('resource_metadata="')[1].split('"')[0]
    resource = httpx.get(where).raise_for_status().json()
    server = httpx.get(resource["authorization_servers"][0] + "/.well-known/openid-configuration").raise_for_status().json()
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    url = server["authorization_endpoint"] + "?" + urlencode({
        "response_type": "code", "client_id": "e2e-mcp-client", "redirect_uri": CALLBACK, "scope": scope, "state": "s",
        "resource": resource["resource"], "code_challenge": challenge, "code_challenge_method": "S256"})
    code, _ = code_from(follow_login(url, "nitin", "Passw0rd!", CALLBACK))
    return httpx.post(server["token_endpoint"], data={
        "grant_type": "authorization_code", "client_id": "e2e-mcp-client", "code": code, "redirect_uri": CALLBACK,
        "code_verifier": verifier}).raise_for_status().json()["access_token"]


def _mtls(name: str) -> httpx.Client:
    o = W / "pki" / name
    return httpx.Client(verify=spiffe_context(str(o / "svid.pem"), str(o / "svid_key.pem"), str(o / "bundle.pem")), timeout=15)


def run(step, sub: str, agent_token) -> None:
    """agent_token(audience, scope) gives a token of the orchestrator's client."""
    token = _sign_in("openid payments:status")
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["sub"] == sub and claims["aud"] == "mandate-mcp" and "email" not in claims and "phone_number" not in claims, claims

    listed = _post(token, "tools/list").raise_for_status().json()["result"]["tools"]
    assert [t["name"] for t in listed] == ["list_recent_payments", "payment_status"], listed
    r = _post(token, "tools/call", "list_recent_payments")
    assert r.status_code == 200 and not r.json()["result"]["isError"], r.text
    payment = next(p for p in r.json()["result"]["structuredContent"]["payments"] if p["status"] == "settled")
    r = _post(token, "tools/call", "payment_status", {"payment_id": payment["payment_id"]})
    seen = r.json()["result"]["structuredContent"]
    assert seen == payment and seen["amount"] == "2450.00" and seen["payee_name"] == "BESCOM", r.text
    assert "50100012341234" not in r.text and "receipt" not in r.text, r.text
    step("another agent signs the user in (PKCE, consent) and asks over MCP: BESCOM 2450.00 settled, no account number, no receipt")

    without = _sign_in("openid")
    assert _post(without, "tools/list").status_code == 401, "a token without the scope has no audience here"
    assert _post(agent_token("bank-agent", "payments:initiate"), "tools/list").status_code == 401
    with _mtls("orchestrator") as c:
        r = c.get(f"{BANK}/v1/payment-status", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401, r.text
    step("a token without the scope and the agent's own token are refused at the MCP server; the client's token is refused at the bank")

    with _mtls("mcp-server") as c:
        stolen = {"Authorization": "Bearer " + agent_token("bank-agent", "payments:initiate payees:read")}
        for method, path in (("POST", "/v1/payments"), ("POST", "/v1/payments:evaluate"), ("GET", "/v1/payees"),
                             ("GET", f"/v1/payments/{payment['payment_id']}")):
            r = c.request(method, BANK + path, headers=stolen, json={} if method == "POST" else None)
            assert r.status_code == 403 and "status_reader_only" in r.text, (path, r.text)
        assert c.get(f"{BANK}/v1/payment-status", headers=stolen).status_code == 403, "nor read status with the agent's token"
    step("the MCP server's identity cannot pay or list payees, even with the agent's token (status_reader_only)")
