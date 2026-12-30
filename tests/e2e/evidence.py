"""Fetch a payment's evidence bundle from the running e2e stack and verify it with tools/mandate-verify.

Used by the journey (delegation_steps.py) and the rogue-agent demo. The bundle comes from the bank
agent (GET /v1/payments/{id}/evidence), which exports it to an operator only (ADR D27): the
operator's mTLS SVID and a mandate-operator token with evidence:read. The public keys are the ones
each service publishes; the trust bundle is the e2e PKI's. Verification itself is offline
(mandate_verify.verify).
"""

from __future__ import annotations

import json
import pathlib
import sys

import httpx

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "tools" / "mandate-verify"), str(ROOT / "contracts" / "tools")]
import bank_response  # noqa: E402

import mandate_verify  # noqa: E402

GATEWAY = "https://127.0.0.1:58102"
BANK = "https://127.0.0.1:58202"
ASPSP_ISS = "0015800001041RHAAY"  # tests/e2e/world.py
KC_TOKEN = "http://127.0.0.1:58080/realms/mandate/protocol/openid-connect/token"


def operator(w: pathlib.Path) -> tuple[httpx.Client, str]:
    """The operator's mTLS client (trust-operator SVID) and a client-credentials token for evidence:read."""
    from mandate_orchestrator.clients.base import spiffe_context
    op = w / "pki" / "trust-operator"
    client = httpx.Client(verify=spiffe_context(str(op / "svid.pem"), str(op / "svid_key.pem"), str(op / "bundle.pem")), timeout=15)
    token = httpx.post(KC_TOKEN, auth=("mandate-operator", "e2e-operator-secret"), data={
        "grant_type": "client_credentials", "scope": "evidence:read"}).raise_for_status().json()["access_token"]
    return client, token


def fetch(c: httpx.Client, trust: str, token: str, payment_id: str, sub: str, out_dir: pathlib.Path,
          trust_bundle: pathlib.Path, keys_client: httpx.Client) -> dict[str, pathlib.Path]:
    """As the operator (c, token from operator()): write bundle.json and the three JWKS files into
    out_dir; return their paths. The public keys are read with keys_client (a peer the gateway's and
    trust authority's listeners accept; the operator SVID is accepted by the bank and trust only)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    r = c.get(f"{BANK}/v1/payments/{payment_id}/evidence", params={"sub": sub}, headers={"Authorization": "Bearer " + token})
    assert r.status_code == 200, f"evidence export: {r.status_code} {r.text}"
    files = {"bundle": out_dir / "bundle.json", "gateway": out_dir / "gateway-jwks.json", "bank": out_dir / "bank-jwks.json",
             "trust": out_dir / "trust-jwks.json", "trust_bundle": trust_bundle,
             "aspsp": trust_bundle.parents[2] / "keys" / "aspsp-jwks.json"}  # from the (fake) external bank, not from Mandate
    files["bundle"].write_text(json.dumps(r.json(), indent=2), encoding="utf-8")
    for name, url in (("gateway", f"{GATEWAY}/.well-known/jwks.json"), ("bank", f"{BANK}/.well-known/jwks.json"), ("trust", f"{trust}/.well-known/jwks.json")):
        k = keys_client.get(url)
        assert k.status_code == 200, f"{name} jwks: {k.status_code}"
        files[name].write_text(k.text, encoding="utf-8")
    return files


def verify(files: dict[str, pathlib.Path], bundle: dict | None = None) -> mandate_verify.Report:
    load = mandate_verify.load_jwks
    b = bundle if bundle is not None else json.loads(files["bundle"].read_text(encoding="utf-8"))
    return mandate_verify.verify(b, files["trust_bundle"].read_text(encoding="utf-8"), load(str(files["gateway"])), load(str(files["bank"])),
                                 load(str(files["trust"])), aspsp_keys=bank_response.load_jwks(str(files["aspsp"])), aspsp_iss=ASPSP_ISS)
