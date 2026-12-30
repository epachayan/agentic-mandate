"""The full user journey, driven from outside like WhatsApp and a browser would.

 1. unlinked user writes "pay my BESCOM bill"     -> link invite (template) on WhatsApp
 2. user opens link, signs in at Keycloak          -> account linked (PKCE, phone must match)
 3. user asks again                                -> Gmail connect link
 4. user completes Google consent                  -> Gmail connected (PKCE)
 5. user asks again                                -> bill found, approval prompt with buttons
 6. a forwarded button pressed from another phone  -> ignored
 7. user taps Approve                              -> payment executed at the bank, settled
 8. confirmations on WhatsApp and email; receipt verifies; bank saw exactly one payment
 9. Agent Trust Layer: the payment carried a delegation; a run cannot exceed its ceiling; a delegation
    for another payee is a hard deny; revoking a run stops its payment sub-agent within the bound;
    an expired delegation is rejected and renewal works
10. MCP server (tests/e2e/mcp_steps.py, ADR D39): another agent signs the user in and reads the payment's status;
    its token and the server's identity can do nothing else
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import pathlib
import re
import sys
import time

import httpx
import jwt

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from kc_login import follow_login

GW = "http://127.0.0.1:58101"
WORLD = "http://127.0.0.1:59000/_inspect"
SECRET = b"e2e-app-secret"
USER, OTHER = "919800000001", "919811111111"
W = pathlib.Path(os.environ.get("E2E_DIR", "/tmp/e2e"))
n = 0


def step(msg: str) -> None:
    print(f"  ✓ {msg}", flush=True)


def webhook(message: dict, sign: bool = True) -> int:
    global n
    n += 1
    message = {"id": f"wamid.in{n}{int(time.time())}", "timestamp": str(int(time.time())), **message}
    body = json.dumps({"object": "whatsapp_business_account", "entry": [{"id": "WABA", "changes": [{"field": "messages", "value": {
        "messaging_product": "whatsapp", "metadata": {"phone_number_id": "PNID"}, "messages": [message]}}]}]}).encode()
    sig = "sha256=" + hmac.new(SECRET if sign else b"wrong", body, hashlib.sha256).hexdigest()
    return httpx.post(f"{GW}/webhooks/whatsapp", content=body, headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"}).status_code


def text(frm: str, body: str) -> int:
    return webhook({"from": frm, "type": "text", "text": {"body": body}})


def button(frm: str, bid: str) -> int:
    return webhook({"from": frm, "type": "interactive", "interactive": {"type": "button_reply", "button_reply": {"id": bid, "title": "x"}}})


def world() -> dict:
    return httpx.get(WORLD).json()


def wait_for(pred, what: str, timeout: float = 30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        got = pred(world())
        if got:
            return got
        time.sleep(0.3)
    raise AssertionError(f"timed out waiting for: {what}\nlogs in {W}/logs")


def wa_after(i: int):
    return lambda w: w["whatsapp"][i:] or None


def body_text(m: dict) -> str:
    if m["type"] == "text":
        return m["text"]["body"]
    if m["type"] == "interactive":
        return m["interactive"]["body"]["text"]
    return " ".join(p["text"] for c in m["template"].get("components", []) if c["type"] == "body" for p in c["parameters"])


def main() -> None:
    print("e2e journey")
    assert webhook({"from": USER, "type": "text", "text": {"body": "x"}}, sign=False) == 401
    step("forged webhook signature rejected (401)")

    # 1. unlinked
    seen = len(world()["whatsapp"])
    assert text(USER, "please pay my BESCOM bill") == 200
    invite = wait_for(wa_after(seen), "link invite")[0]
    link_url = re.search(r"http://\S+/link/start\?t=\S+", body_text(invite)).group(0)
    assert invite["type"] == "text" and invite["to"] == USER
    step("unlinked number got a link invite (inside the 24 h window, so free-form)")

    # 2. link via Keycloak
    callback = follow_login(link_url, "nitin", "Passw0rd!", "http://127.0.0.1:58090/link/callback")
    r = httpx.get(callback)
    assert r.status_code == 200 and "Linked" in r.text, r.text
    step("signed in at Keycloak (code + PKCE); phone matched; account linked")
    assert httpx.get(callback).status_code == 400
    step("link callback is single-use")

    # 3. Gmail not connected yet
    seen = len(world()["whatsapp"])
    text(USER, "please pay my BESCOM bill")
    msg = wait_for(wa_after(seen), "gmail connect link")[0]
    g_url = re.search(r"http://127\.0\.0\.1:59000/google/auth\S+", body_text(msg)).group(0)
    assert msg["type"] == "text"
    step("asked to connect Gmail (free-form text: inside the 24 h window now)")

    # 4. Google consent
    r = httpx.get(g_url, follow_redirects=True)
    assert r.status_code == 200 and "Gmail connected" in r.text, r.text
    step("Gmail connected via OAuth code + PKCE; refresh token sealed at rest")

    # 5. bill -> approval prompt
    seen = len(world()["whatsapp"])
    text(USER, "please pay my BESCOM bill")
    prompt = wait_for(lambda w: [m for m in w["whatsapp"][seen:] if m["type"] == "interactive"] or None, "approval prompt", 45)[0]
    ptxt = body_text(prompt)
    assert "₹2,450.00" in ptxt and "BESCOM" in ptxt and "XXXXXXXX1234" in ptxt and "99,999" not in ptxt, ptxt
    buttons = [b["reply"]["id"] for b in prompt["interactive"]["action"]["buttons"]]
    step("approval prompt: ₹2,450.00 to BESCOM (XXXXXXXX1234); injected ₹99,999 instruction ignored")
    assert all(a["system_mentions_untrusted"] for a in world()["anthropic"] if a["tool"] == "BillExtraction")
    assert world()["aspsp"] == []
    step("nothing sent to the bank before approval")

    # 6. forwarded button from another phone
    button(OTHER, buttons[0])
    time.sleep(2)
    assert world()["aspsp"] == []
    step("Approve pressed from a different phone: ignored")

    # 7. approve
    seen = len(world()["whatsapp"])
    button(USER, buttons[0])
    pay = wait_for(lambda w: w["aspsp"] or None, "payment at the bank", 30)
    assert pay[0]["amount"] == {"Amount": "2450.00", "Currency": "INR"} and pay[0]["creditor"]["Identification"] == "HDFC0000001:50100012341234"
    step("bank received one VRP payment: private_key_jwt + detached JWS verified, registered creditor")

    # 8. confirmations
    done = wait_for(lambda w: [m for m in w["whatsapp"][seen:] if "Paid ₹2,450.00" in body_text(m)] or None, "settled message", 45)
    mail = wait_for(lambda w: [m for m in w["smtp"] if m["to"] == "nitin@example.com"] or None, "email receipt", 20)
    step(f"WhatsApp: \"{body_text(done[0])}\"")
    step(f"email sent to {mail[0]['to']}")

    # receipt verifies against the bank agent's published key
    import psycopg
    with psycopg.connect("postgresql://postgres@127.0.0.1:55432/e2e_bank") as c:
        rows = c.execute("SELECT status, receipt, approval_jti, intent_hash FROM payments").fetchall()
    assert len(rows) == 1 and rows[0][0] == "settled"
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    pub = load_pem_private_key((W / "keys/receipt.pem").read_bytes(), None).public_key()
    claims = jwt.decode(rows[0][1], pub, algorithms=["ES256"], options={"verify_aud": False})
    assert jwt.get_unverified_header(rows[0][1])["typ"] == "mandate-receipt+jwt"
    assert claims["status"] == "settled" and claims["intent_hash"] == rows[0][3] and claims["approval_jti"] == rows[0][2]
    step("signed receipt verifies; binds intent hash and approval id")

    # replays change nothing
    button(USER, buttons[0])
    text(USER, "please pay my BESCOM bill") and time.sleep(4)
    assert len(world()["aspsp"]) == 1
    step("second Approve tap and repeated request do not pay twice")

    # 9. Agent Trust Layer (tests/e2e/delegation_steps.py): containment with a stolen orchestrator identity.
    # make demo stops here: its kill switch would block the user the demo then plays with.
    if os.environ.get("JOURNEY_SKIP_TRUST_STEPS") == "1":
        print("PASS (trust layer steps skipped for the demo)")
        return
    import delegation_steps
    import mcp_steps
    mcp_steps.run(step, (W / "sub").read_text().strip(), delegation_steps._token)  # 10: another agent asks, over MCP
    delegation_steps.run(step, (W / "sub").read_text().strip())
    print("PASS")


if __name__ == "__main__":
    main()
