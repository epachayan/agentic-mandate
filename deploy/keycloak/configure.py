#!/usr/bin/env python3
"""Idempotent Keycloak realm configuration for Mandate (Keycloak 26.x admin REST API).

Creates or updates: the realm and its token lifetimes, the user profile (verified phone number),
one client scope per API permission (each carrying an audience mapper, so an RFC 8693 exchange
for that scope yields a token for exactly that service), the agent client (confidential, PKCE
required, standard token exchange, private_key_jwt or secret), and the resource-server clients.

    KC_URL=https://id.mandate.example KC_ADMIN=... KC_ADMIN_PASSWORD=... \\
      python configure.py --agent-jwks-url https://agent.mandate.example/.well-known/jwks.json \\
        --redirect-uri https://agent.mandate.example/link/callback

Re-running converges the realm to this definition; it never deletes users.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import httpx

REALM = "mandate"
SCOPES = {  # client scope -> audience it unlocks
    "mail:read": "gateway",
    "approvals:request": "gateway",
    "notify:send": "gateway",
    "channel:system": "gateway",
    "payees:read": "bank-agent",
    "payments:initiate": "bank-agent",
    "delegations:issue": "trust-authority",
    "delegations:revoke": "trust-authority",
    "delegations:revoke_any": "trust-authority",
    "evidence:read": "bank-agent",
    "payments:reconcile": "bank-agent",
}
# Scopes only the operator client holds: the kill switch (ADR D17), dispute evidence (ADR D27)
# and recording the bank's answer about an unresolved payment (ADR D35).
OPERATOR_ONLY = {"delegations:revoke_any", "evidence:read", "payments:reconcile"}
AGENT_SCOPES = [s for s in SCOPES if s not in OPERATOR_ONLY]
# The MCP server (ADR D39). A client asks for payments:status, which is good at the MCP server only; the server
# exchanges it for payments:read, which only its own client holds and which cannot pay.
MCP_SERVER = "mandate-mcp"
MCP_CLIENT_SCOPE, MCP_BANK_SCOPE = "payments:status", "payments:read"
OPERATOR_SCOPES = ["delegations:revoke", "delegations:revoke_any", "evidence:read", "payments:reconcile"]


class Admin:
    def __init__(self, base: str, user: str, password: str) -> None:
        self.base = base.rstrip("/")
        tok = httpx.post(f"{self.base}/realms/master/protocol/openid-connect/token",
                         data={"grant_type": "password", "client_id": "admin-cli", "username": user, "password": password}, timeout=30).json()
        self.h = httpx.Client(base_url=f"{self.base}/admin/realms", headers={"Authorization": f"Bearer {tok['access_token']}"}, timeout=30)

    def get(self, path: str, **params):
        r = self.h.get(path, params=params)
        r.raise_for_status()
        return r.json()

    def put(self, path: str, body) -> None:
        self.h.put(path, json=body).raise_for_status()

    def post(self, path: str, body) -> httpx.Response:
        r = self.h.post(path, json=body)
        if r.status_code not in (201, 204, 409):
            r.raise_for_status()
        return r


def ensure_realm(a: Admin) -> None:
    body = {"realm": REALM, "enabled": True, "sslRequired": "external", "registrationAllowed": False,
            "accessTokenLifespan": 300, "ssoSessionIdleTimeout": 1800, "ssoSessionMaxLifespan": 36000,
            "offlineSessionIdleTimeout": 2592000, "revokeRefreshToken": True, "refreshTokenMaxReuse": 0,
            "bruteForceProtected": True, "defaultSignatureAlgorithm": "RS256",
            "attributes": {"frontendUrl": os.environ.get("KC_FRONTEND_URL", "")}}
    if a.h.get(f"/{REALM}").status_code == 404:
        a.post("", body)
    else:
        a.put(f"/{REALM}", body)
    profile = a.get(f"/{REALM}/users/profile")
    names = {x["name"] for x in profile["attributes"]}
    for attr in ("phoneNumber", "phoneNumberVerified"):
        if attr not in names:
            profile["attributes"].append({"name": attr, "displayName": attr, "permissions": {"view": ["admin", "user"], "edit": ["admin"]},
                                          "multivalued": False, "validations": {}})
    a.put(f"/{REALM}/users/profile", profile)


def ensure_scope(a: Admin, name: str, audience: str | None, mappers: list[dict] | None = None, consent: str | None = None) -> str:
    existing = {s["name"]: s for s in a.get(f"/{REALM}/client-scopes")}
    body = {"name": name, "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "true" if consent else "false",
                           "consent.screen.text": consent or ""}}
    if name not in existing:
        a.post(f"/{REALM}/client-scopes", body)
        existing = {s["name"]: s for s in a.get(f"/{REALM}/client-scopes")}
    sid = existing[name]["id"]
    want = list(mappers or [])
    if audience:
        want.append({"name": f"aud-{audience}", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                     "config": {"included.client.audience": audience, "access.token.claim": "true", "id.token.claim": "false",
                                "introspection.token.claim": "true"}})
    have = {m["name"] for m in a.get(f"/{REALM}/client-scopes/{sid}/protocol-mappers/models")}
    for m in want:
        if m["name"] not in have:
            a.post(f"/{REALM}/client-scopes/{sid}/protocol-mappers/models", m)
    return sid


def attr_mapper(name: str, attr: str, claim: str, typ: str) -> dict:
    return {"name": name, "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-attribute-mapper",
            "config": {"user.attribute": attr, "claim.name": claim, "jsonType.label": typ, "id.token.claim": "true",
                       "access.token.claim": "true", "userinfo.token.claim": "true", "introspection.token.claim": "true"}}


def ensure_client(a: Admin, client_id: str, body: dict) -> str:
    found = a.get(f"/{REALM}/clients", clientId=client_id)
    if not found:
        a.post(f"/{REALM}/clients", {"clientId": client_id, **body})
        found = a.get(f"/{REALM}/clients", clientId=client_id)
    else:
        a.put(f"/{REALM}/clients/{found[0]['id']}", {**found[0], **body})
    return found[0]["id"]


def set_client_scopes(a: Admin, cid: str, default: set[str], optional: set[str]) -> None:
    """Exactly these scopes: Keycloak gives every new client the realm's defaults (email, profile, phone, ...)."""
    by_name = {s["name"]: s["id"] for s in a.get(f"/{REALM}/client-scopes")}
    for kind, want in (("default", default), ("optional", optional)):
        path = f"/{REALM}/clients/{cid}/{kind}-client-scopes"
        have = {s["name"] for s in a.get(path)}
        for name in have - want:
            a.h.delete(f"{path}/{by_name[name]}").raise_for_status()
        for name in want - have:
            a.put(f"{path}/{by_name[name]}", {})


def ensure_mcp(a: Admin, jwks_url: str | None, secret: str | None, clients: list[str]) -> None:
    """The MCP server's client, its two scopes and the MCP clients an operator registers (name=redirect_uri)."""
    server = {"enabled": True, "publicClient": False, "protocol": "openid-connect", "standardFlowEnabled": False,
              "directAccessGrantsEnabled": False, "implicitFlowEnabled": False, "serviceAccountsEnabled": False,
              "fullScopeAllowed": False, "attributes": {"standard.token.exchange.enabled": "true",
                                                        "standard.token.exchange.enableRefreshRequestedTokenType": "NO"}}
    if jwks_url:
        server["clientAuthenticatorType"] = "client-jwt"
        server["attributes"].update({"use.jwks.url": "true", "jwks.url": jwks_url, "token.endpoint.auth.signing.alg": "ES256"})
    else:
        server["clientAuthenticatorType"] = "client-secret"
        server["secret"] = secret
    sid = ensure_client(a, MCP_SERVER, server)
    ensure_scope(a, MCP_CLIENT_SCOPE, MCP_SERVER, consent="See the status of your Mandate payments. It cannot pay.")
    ensure_scope(a, MCP_BANK_SCOPE, "bank-agent")
    set_client_scopes(a, sid, {"basic"}, {MCP_BANK_SCOPE})
    for spec in clients:
        name, _, redirect = spec.partition("=")
        cid = ensure_client(a, name, {
            "enabled": True, "publicClient": True, "protocol": "openid-connect", "standardFlowEnabled": True, "directAccessGrantsEnabled": False,
            "implicitFlowEnabled": False, "serviceAccountsEnabled": False, "fullScopeAllowed": False, "consentRequired": True,
            "redirectUris": [redirect], "webOrigins": [], "attributes": {"pkce.code.challenge.method": "S256"}})
        set_client_scopes(a, cid, {"basic"}, {MCP_CLIENT_SCOPE})


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--redirect-uri", required=True)
    p.add_argument("--agent-jwks-url", help="JWKS of the agent's private_key_jwt key (production)")
    p.add_argument("--agent-secret", help="client secret instead of private_key_jwt (development only)")
    p.add_argument("--dev-user", action="append", default=[], help="username:password:phone:email (development only)")
    p.add_argument("--operator-jwks-url", help="JWKS of the operator client's private_key_jwt key (production)")
    p.add_argument("--operator-secret", help="operator client secret (development only)")
    p.add_argument("--mcp-jwks-url", help="JWKS of the MCP server's private_key_jwt key (production)")
    p.add_argument("--mcp-secret", help="MCP server client secret (development only)")
    p.add_argument("--mcp-client", action="append", default=[], help="an MCP client that may ask for payment status: client_id=redirect_uri")
    args = p.parse_args()
    if args.mcp_client and not (args.mcp_jwks_url or args.mcp_secret):
        sys.exit("--mcp-client needs --mcp-jwks-url or --mcp-secret")
    if not args.agent_jwks_url and not args.agent_secret:
        sys.exit("one of --agent-jwks-url or --agent-secret is required")

    a = Admin(os.environ["KC_URL"], os.environ["KC_ADMIN"], os.environ["KC_ADMIN_PASSWORD"])
    ensure_realm(a)

    for rs in ("gateway", "bank-agent", "trust-authority"):  # resource servers: valid audiences, no flows of their own
        ensure_client(a, rs, {"enabled": True, "publicClient": False, "standardFlowEnabled": False, "directAccessGrantsEnabled": False,
                              "serviceAccountsEnabled": False, "implicitFlowEnabled": False, "bearerOnly": False})

    phone = ensure_scope(a, "phone", None, [attr_mapper("phone number", "phoneNumber", "phone_number", "String"),
                                            attr_mapper("phone number verified", "phoneNumberVerified", "phone_number_verified", "boolean")])
    scope_ids = {name: ensure_scope(a, name, aud) for name, aud in SCOPES.items()}
    # The agent itself must be an audience of its base user tokens so it may exchange them.
    self_aud = ensure_scope(a, "agent-audience", "mandate-agent")

    agent = {"enabled": True, "publicClient": False, "protocol": "openid-connect", "standardFlowEnabled": True,
             "directAccessGrantsEnabled": False, "implicitFlowEnabled": False, "serviceAccountsEnabled": True,
             "redirectUris": [args.redirect_uri], "webOrigins": [], "consentRequired": False, "fullScopeAllowed": False,
             "attributes": {"pkce.code.challenge.method": "S256", "standard.token.exchange.enabled": "true",
                            "standard.token.exchange.enableRefreshRequestedTokenType": "NO",
                            "use.refresh.tokens": "true", "post.logout.redirect.uris": "+"}}
    if args.agent_jwks_url:
        agent["clientAuthenticatorType"] = "client-jwt"
        agent["attributes"].update({"use.jwks.url": "true", "jwks.url": args.agent_jwks_url, "token.endpoint.auth.signing.alg": "ES256"})
    else:
        agent["clientAuthenticatorType"] = "client-secret"
        agent["secret"] = args.agent_secret
    cid = ensure_client(a, "mandate-agent", agent)

    defaults = {s["name"] for s in a.get(f"/{REALM}/clients/{cid}/default-client-scopes")}
    optionals = {s["name"] for s in a.get(f"/{REALM}/clients/{cid}/optional-client-scopes")}
    by_name = {s["name"]: s["id"] for s in a.get(f"/{REALM}/client-scopes")}
    for name in ("openid", "basic", "email", "profile", "agent-audience", "phone"):
        if name in optionals:
            # Keycloak attaches "phone" as optional to new clients; token exchange drops optional
            # scopes, and the gateway needs phone_number in every exchanged token.
            a.h.delete(f"/{REALM}/clients/{cid}/optional-client-scopes/{by_name[name]}").raise_for_status()
        if name in by_name and name not in defaults:
            a.put(f"/{REALM}/clients/{cid}/default-client-scopes/{by_name[name]}", {})
    for name in [*AGENT_SCOPES, "offline_access"]:
        if name in by_name and name not in optionals:
            a.put(f"/{REALM}/clients/{cid}/optional-client-scopes/{by_name[name]}", {})
    _ = (phone, scope_ids, self_aud)

    # Operator client (kill switch, dispute evidence, reconciliation): client credentials only, holds
    # delegations:revoke, delegations:revoke_any, evidence:read and payments:reconcile; the trust authority and the bank
    # agent also require the operator SPIFFE ID.
    if args.operator_jwks_url or args.operator_secret:
        op = {"enabled": True, "publicClient": False, "protocol": "openid-connect", "standardFlowEnabled": False,
              "directAccessGrantsEnabled": False, "implicitFlowEnabled": False, "serviceAccountsEnabled": True,
              "fullScopeAllowed": False, "attributes": {}}
        if args.operator_jwks_url:
            op["clientAuthenticatorType"] = "client-jwt"
            op["attributes"].update({"use.jwks.url": "true", "jwks.url": args.operator_jwks_url, "token.endpoint.auth.signing.alg": "ES256"})
        else:
            op["clientAuthenticatorType"] = "client-secret"
            op["secret"] = args.operator_secret
        oid = ensure_client(a, "mandate-operator", op)
        op_optionals = {s["name"] for s in a.get(f"/{REALM}/clients/{oid}/optional-client-scopes")}
        for name in OPERATOR_SCOPES:
            if name not in op_optionals:
                a.put(f"/{REALM}/clients/{oid}/optional-client-scopes/{by_name[name]}", {})

    if args.mcp_jwks_url or args.mcp_secret:
        ensure_mcp(a, args.mcp_jwks_url, args.mcp_secret, args.mcp_client)

    for spec in args.dev_user:
        username, password, phone_no, email = spec.split(":")
        a.post(f"/{REALM}/users", {"username": username, "enabled": True, "email": email, "emailVerified": True,
                                   "firstName": username, "lastName": "Test",
                                   "attributes": {"phoneNumber": [phone_no], "phoneNumberVerified": ["true"]},
                                   "credentials": [{"type": "password", "value": password, "temporary": False}]})
    print(json.dumps({"realm": REALM, "agent_client": cid, "scopes": sorted(SCOPES)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
