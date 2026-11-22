"""Account linking: OAuth 2.1 authorization code + PKCE (S256), bound to the WhatsApp number.

The link ticket proves which number the invite was sent to; the ID token must carry that same
number as a verified phone_number, so a forwarded link cannot attach someone else's account.
"""

from __future__ import annotations

import base64
import hashlib
import html
import secrets
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import jwt
import structlog
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from ..db import Database, Link, LinkSession
from ..events.dispatch import LinkTickets
from .tokens import TokenError, TokenService
from .vault import Keyring

log = structlog.get_logger()
HEADERS = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'", "Referrer-Policy": "no-referrer",
           "Cache-Control": "no-store"}


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(f"<!doctype html><meta charset=utf-8><title>Mandate</title><body style='font-family:system-ui;"
                        f"max-width:32rem;margin:4rem auto'><h1>{html.escape(title)}</h1><p>{html.escape(body)}</p>",
                        status_code=status, headers=HEADERS)


def router(*, db: Database, tokens: TokenService, keyring: Keyring, tickets: LinkTickets, authorize_endpoint: str,
           client_id: str, redirect_uri: str, issuer: str, jwks: jwt.PyJWKClient) -> APIRouter:
    r = APIRouter()

    @r.get("/link/start")
    async def start(t: str) -> object:
        wa_id = tickets.verify(t)
        if wa_id is None:
            return _page("Link expired", "Ask on WhatsApp for a new link.", 400)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(16)
        await db.put_link_session(LinkSession(state, wa_id, verifier, nonce, datetime.now(UTC) + timedelta(minutes=10)))
        q = urlencode({"response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
                       "scope": "openid offline_access phone email", "state": state, "nonce": nonce,
                       "code_challenge": challenge, "code_challenge_method": "S256"})
        return RedirectResponse(f"{authorize_endpoint}?{q}", status_code=302, headers=HEADERS)

    @r.get("/link/callback")
    async def callback(request: Request) -> object:
        q = request.query_params
        if q.get("error"):
            return _page("Not linked", "Sign-in was cancelled.", 400)
        session = await db.take_link_session(q.get("state", ""))
        if session is None:
            return _page("Link expired", "This link expired or was already used. Ask on WhatsApp for a new one.", 400)
        try:
            body = await tokens.exchange_code(q.get("code", ""), session.verifier, redirect_uri)
        except TokenError:
            log.warning("code exchange failed")
            return _page("Not linked", "Sign-in failed. Ask on WhatsApp for a new link.", 400)
        try:
            key = jwks.get_signing_key_from_jwt(body["id_token"])
            claims = jwt.decode(body["id_token"], key.key, algorithms=["RS256", "PS256", "ES256"], audience=client_id,
                                issuer=issuer, options={"require": ["exp", "iat", "sub", "nonce"]}, leeway=30)
        except (jwt.PyJWTError, KeyError) as e:
            log.warning("id token rejected", err=str(e))
            return _page("Not linked", "Sign-in could not be verified.", 400)
        if not secrets.compare_digest(claims.get("nonce", ""), session.nonce):
            return _page("Not linked", "Sign-in could not be verified.", 400)
        phone = str(claims.get("phone_number", "")).lstrip("+").replace(" ", "")
        if not claims.get("phone_number_verified") or phone != session.wa_id:
            log.warning("phone mismatch on link", subject=claims["sub"])
            return _page("Not linked", "The account's verified phone number does not match this WhatsApp number.", 403)
        if "refresh_token" not in body:
            return _page("Not linked", "Offline access was not granted.", 400)
        await db.put_link(Link(session.wa_id, claims["sub"], keyring.seal(body["refresh_token"], claims["sub"]), keyring.active))
        tokens.forget(claims["sub"])
        log.info("account linked", subject=claims["sub"])
        return _page("Linked", "You're all set. Go back to WhatsApp and tell me which bill to pay.")

    return r
