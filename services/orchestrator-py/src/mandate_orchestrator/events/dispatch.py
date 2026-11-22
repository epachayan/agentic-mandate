"""Turns CloudEvents into graph runs and resumptions.

Delivery is at-least-once, so every handler is idempotent three ways: the event id is recorded in
an inbox, the run id is derived from the triggering event id (a redelivered message maps to the
same run), and a resume is applied only if the run is actually waiting for that exact approval
or payment.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Protocol

import structlog
from langgraph.types import Command
from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.propagate import extract
from pydantic import BaseModel, Field, ValidationError

from ..graph.notifications import send_notification
from ..graph.state import Deps
from ..security.tokens import NotLinked

log = structlog.get_logger()
tracer = trace.get_tracer("mandate.orchestrator")

TYPE_MESSAGE = "io.mandate.channel.message_received.v1"
TYPE_APPROVAL = "io.mandate.approval.decided.v1"
TYPE_PAYMENT = "io.mandate.payment.status_changed.v1"


class CloudEvent(BaseModel):
    specversion: str = Field(pattern=r"^1\.0$")
    id: str = Field(min_length=1, max_length=128)
    source: str
    type: str
    time: str
    traceparent: str | None = None
    tracestate: str | None = None
    correlationid: str | None = None
    data: dict[str, Any]


class MessageData(BaseModel):
    channel: str
    message_id: str
    wa_id: str = Field(pattern=r"^[0-9]{6,15}$")
    kind: str
    text: str | None = None


class ApprovalData(BaseModel):
    approval_id: str
    correlation_id: str
    subject: str
    intent_hash: str
    decision: str
    assertion: str | None = None


class PaymentData(BaseModel):
    payment_id: str
    client_reference: str
    subject: str
    intent_hash: str
    status: str
    reason: str | None = None
    receipt: str | None = None


class PoisonEvent(Exception):
    """Unparseable or contract-violating: terminate, do not redeliver."""


class Store(Protocol):
    async def seen(self, event_id: str) -> bool: ...
    async def mark_seen(self, event_id: str, event_type: str) -> None: ...
    def run_lock(self, run_id: str) -> Any: ...
    async def link_by_wa_id(self, wa_id: str) -> Any: ...


def run_id_for(event_id: str) -> str:
    return "run_" + base64.urlsafe_b64encode(hashlib.sha256(event_id.encode()).digest()[:16]).rstrip(b"=").decode()


class LinkTickets:
    """Short-lived HMAC tickets that bind an account-link flow to the WhatsApp number it was sent to."""

    def __init__(self, key: bytes, ttl: int = 600) -> None:
        self._key, self._ttl = key, ttl

    def issue(self, wa_id: str) -> str:
        body = base64.urlsafe_b64encode(json.dumps({"wa": wa_id, "exp": int(time.time()) + self._ttl, "n": secrets.token_urlsafe(8)},
                                                   separators=(",", ":")).encode()).rstrip(b"=").decode()
        mac = base64.urlsafe_b64encode(hmac.new(self._key, body.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        return f"{body}.{mac}"

    def verify(self, ticket: str) -> str | None:
        body, _, mac = ticket.partition(".")
        want = base64.urlsafe_b64encode(hmac.new(self._key, body.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
        if not mac or not hmac.compare_digest(mac, want):
            return None
        try:
            claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        except (ValueError, json.JSONDecodeError):
            return None
        return claims["wa"] if claims.get("exp", 0) > time.time() else None


@dataclass
class Dispatcher:
    graph: Any
    deps: Deps
    store: Store
    tickets: LinkTickets
    public_base_url: str

    async def handle(self, raw: bytes) -> str:
        """Process one event. Returns a short outcome label (for metrics and tests)."""
        try:
            evt = CloudEvent.model_validate_json(raw)
        except ValidationError as e:
            raise PoisonEvent(f"invalid CloudEvent: {e.errors()[:1]}") from e
        if await self.store.seen(evt.id):
            return "duplicate"
        ctx = extract({"traceparent": evt.traceparent} if evt.traceparent else {})
        token = otel_context.attach(ctx)
        try:
            with tracer.start_as_current_span(f"handle {evt.type}", attributes={"cloudevents.event_id": evt.id}):
                outcome = await self._route(evt)
        finally:
            otel_context.detach(token)
        await self.store.mark_seen(evt.id, evt.type)
        return outcome

    async def _route(self, evt: CloudEvent) -> str:
        try:
            if evt.type == TYPE_MESSAGE:
                return await self._message(evt.id, MessageData.model_validate(evt.data))
            if evt.type == TYPE_APPROVAL:
                approval = ApprovalData.model_validate(evt.data)
                return await self._resume(approval.correlation_id, "await_approval", "approval", "approval_id", approval.approval_id,
                                          approval.model_dump())
            if evt.type == TYPE_PAYMENT:
                payment = PaymentData.model_validate(evt.data)
                if payment.status == "accepted":
                    return "ignored_accepted"  # the run learnt this from the submit response
                return await self._resume(payment.client_reference, "await_settlement", "payment", "payment_id", payment.payment_id,
                                          payment.model_dump())
        except ValidationError as e:
            raise PoisonEvent(f"invalid {evt.type} data: {e.errors()[:1]}") from e
        return "ignored_type"

    async def _message(self, event_id: str, d: MessageData) -> str:
        link = await self.store.link_by_wa_id(d.wa_id)
        if link is None:
            url = f"{self.public_base_url}/link/start?t={self.tickets.issue(d.wa_id)}"
            token = await self.deps.tokens.service_token("channel:system")
            await self.deps.gateway.link_invite(token, d.wa_id, url)
            return "link_invited"
        if d.kind != "text" or not d.text:
            try:
                token = await self.deps.tokens.user_token(link.subject, "gateway", "notify:send")
                # no run, so no delegation: an enforcing gateway refuses this reply (PLAN risk 9, logged)
                await send_notification(self.deps, token, f"{event_id}:unsupported", "I can only read text messages for now.", ["whatsapp"])
            except NotLinked:
                pass
            return "unsupported"
        run_id = run_id_for(event_id)
        config = {"configurable": {"thread_id": run_id}}
        async with self.store.run_lock(run_id):
            snap = await self.graph.aget_state(config)
            if snap.values and not snap.next:
                return "already_finished"
            if snap.values and snap.interrupts:
                return "already_waiting"
            payload = None if snap.values else {"run_id": run_id, "subject": link.subject, "wa_id": d.wa_id, "text": d.text}
            try:
                await self.graph.ainvoke(payload, config, context=self.deps, durability="sync")
            except NotLinked:
                log.warning("user unlinked mid-run", run_id=run_id)
                return "not_linked"
        return "started" if payload else "continued"

    async def _resume(self, run_id: str, node: str, key: str, id_field: str, expected: str, value: dict) -> str:
        config = {"configurable": {"thread_id": run_id}}
        async with self.store.run_lock(run_id):
            snap = await self.graph.aget_state(config)
            if not snap.values:
                log.warning("event for unknown run", run_id=run_id, node=node)
                return "unknown_run"
            waiting = node in (snap.next or ()) and bool(snap.interrupts)
            current = (snap.values.get(key) or {}).get(id_field)
            if not waiting or current != expected:
                return "not_waiting"
            await self.graph.ainvoke(Command(resume=value), config, context=self.deps, durability="sync")
        return "resumed"
