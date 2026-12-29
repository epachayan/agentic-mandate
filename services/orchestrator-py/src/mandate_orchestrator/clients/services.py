"""Typed calls to the gateway, the bank agent and the trust authority. Every mutating call carries an
idempotency key derived from the run id, so a retried graph node can never double-act. Calls made on
behalf of a run carry its Mandate-Delegation header when one exists (contracts/delegation.md)."""

from __future__ import annotations

from typing import Any

from .base import Problem, ServiceClient

DELEGATION_HEADER = "Mandate-Delegation"


def _headers(delegation: str | None, extra: dict[str, str] | None = None) -> dict[str, str] | None:
    """Request headers: the Mandate-Delegation header when the run has one, plus extra."""
    headers = dict(extra or {})
    if delegation:
        headers[DELEGATION_HEADER] = delegation
    return headers or None


class Gateway:
    def __init__(self, client: ServiceClient) -> None:
        self._http = client

    async def aclose(self) -> None:
        """Close the underlying HTTP connection pool."""
        await self._http.aclose()

    async def search_mail(self, token: str, query: str, limit: int = 10, delegation: str | None = None) -> list[dict]:
        _, body = await self._http.request("GET", "/v1/mail/messages", token=token, params={"q": query, "max": limit}, headers=_headers(delegation))
        return body.get("messages", [])

    async def get_mail(self, token: str, message_id: str, delegation: str | None = None) -> dict:
        _, body = await self._http.request("GET", f"/v1/mail/messages/{message_id}", token=token, headers=_headers(delegation))
        return body

    async def connect_google(self, token: str, delegation: str | None = None) -> str:
        _, body = await self._http.request("POST", "/v1/connections/google", token=token, json={}, headers=_headers(delegation))
        return body["authorize_url"]

    async def create_approval(self, token: str, idem: str, correlation_id: str, intent: dict, display: dict, ttl: int,
                              delegation: str | None = None) -> dict:
        _, body = await self._http.request("POST", "/v1/approvals", token=token, ok=(201,), headers=_headers(delegation, {"Idempotency-Key": idem}),
                                       json={"correlation_id": correlation_id, "intent": intent, "display": display, "ttl_seconds": ttl})
        return body

    async def notify(self, token: str, idem: str, text: str, channels: list[str], email_subject: str | None = None,
                     delegation: str | None = None) -> dict:
        req: dict[str, Any] = {"idempotency_key": idem, "text": text, "channels": channels}
        if email_subject:
            req["email_subject"] = email_subject
        _, body = await self._http.request("POST", "/v1/notifications", token=token, json=req, headers=_headers(delegation))
        return body

    async def link_invite(self, service_token: str, wa_id: str, url: str) -> None:
        await self._http.request("POST", "/v1/system/link-invites", token=service_token, json={"wa_id": wa_id, "url": url})


class Bank:
    def __init__(self, client: ServiceClient) -> None:
        self._http = client

    async def aclose(self) -> None:
        """Close the underlying HTTP connection pool."""
        await self._http.aclose()

    async def payees(self, token: str, delegation: str | None = None) -> list[dict]:
        _, body = await self._http.request("GET", "/v1/payees", token=token, headers=_headers(delegation))
        return body.get("payees", [])

    async def mandates(self, token: str, delegation: str | None = None) -> list[dict]:
        _, body = await self._http.request("GET", "/v1/mandates", token=token, headers=_headers(delegation))
        return body.get("mandates", [])

    async def evaluate(self, token: str, intent: dict, assertion: str | None = None, delegation: str | None = None) -> dict:
        req: dict[str, Any] = {"intent": intent}
        if assertion:
            req["approval_assertion"] = assertion
        _, body = await self._http.request("POST", "/v1/payments:evaluate", token=token, json=req, headers=_headers(delegation))
        return body

    async def submit(self, token: str, idem: str, client_reference: str, intent: dict, assertion: str | None,
                     extraction_claim: dict, delegation: str | None = None) -> tuple[int, dict]:
        req: dict[str, Any] = {"intent": intent, "client_reference": client_reference, "extraction_claim": extraction_claim}
        if assertion:
            req["approval_assertion"] = assertion
        return await self._http.request("POST", "/v1/payments", token=token, ok=(200, 202), headers=_headers(delegation, {"Idempotency-Key": idem}), json=req)

    async def payment(self, token: str, payment_id: str, delegation: str | None = None) -> dict:
        _, body = await self._http.request("GET", f"/v1/payments/{payment_id}", token=token, headers=_headers(delegation))
        return body


class TrustAuthority:
    """The trust authority (contracts/delegation.md section 7). Responses are idempotent per key."""

    def __init__(self, client: ServiceClient) -> None:
        self._http = client

    async def aclose(self) -> None:
        """Close the underlying HTTP connection pool."""
        await self._http.aclose()

    async def issue_run(self, token: str, idem: str, run_id: str, scopes: list[str], ttl: int,
                        currency: str | None = None, max_amount_minor: int | None = None) -> dict:
        req: dict[str, Any] = {"kind": "run", "run_id": run_id, "scopes": scopes, "ttl_seconds": ttl}
        if currency is not None:
            req.update(currency=currency, max_amount_minor=max_amount_minor)
        _, body = await self._http.request("POST", "/v1/agents", token=token, ok=(200, 201), headers={"Idempotency-Key": idem}, json=req)
        return body

    async def issue_payment(self, token: str, idem: str, parent_certificate: str, payee_id: str, currency: str,
                            max_amount_minor: int, ttl: int) -> dict:
        req = {"kind": "payment", "parent": parent_certificate, "scopes": ["payments:initiate"], "payee_id": payee_id,
               "currency": currency, "max_amount_minor": max_amount_minor, "ttl_seconds": ttl}
        _, body = await self._http.request("POST", "/v1/agents", token=token, ok=(200, 201), headers={"Idempotency-Key": idem}, json=req)
        return body

    async def renew(self, token: str, idem: str, serial: str) -> dict:
        _, body = await self._http.request("POST", f"/v1/agents/{serial}:renew", token=token, ok=(200, 201), headers={"Idempotency-Key": idem})
        return body

    async def revoke_run(self, token: str, idem: str, run_id: str, reason: str) -> dict:
        _, body = await self._http.request("POST", "/v1/revocations", token=token, headers={"Idempotency-Key": idem},
                                       json={"by": "run_id", "value": run_id, "reason": reason})
        return body


__all__ = ["DELEGATION_HEADER", "Bank", "Gateway", "Problem", "TrustAuthority"]
