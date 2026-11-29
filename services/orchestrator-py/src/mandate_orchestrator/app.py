"""Process wiring: FastAPI (linking, health, metrics) + JetStream consumer + LangGraph on Postgres."""

from __future__ import annotations

import base64
import contextlib
import logging
from collections.abc import MutableMapping
from typing import Any

import httpx
import jwt
import structlog
from fastapi import FastAPI, Response
from opentelemetry import trace
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from .clients.base import ServiceClient, spiffe_context
from .clients.services import Bank, Gateway, TrustAuthority
from .config import Settings
from .db import Database
from .events.consumer import Consumer
from .events.dispatch import Dispatcher, LinkTickets
from .graph import rules
from .graph.builder import build
from .graph.state import Deps
from .llm import LangChainBrain
from .security import linking
from .security.tokens import TokenService
from .security.vault import Keyring


def configure_logging() -> None:
    structlog.configure(processors=[structlog.contextvars.merge_contextvars, structlog.processors.add_log_level,
                                    structlog.processors.TimeStamper(fmt="iso"), _trace_ids,
                                    structlog.processors.format_exc_info, structlog.processors.JSONRenderer()],
                        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO))


def _trace_ids(_logger: Any, _method: str, event: MutableMapping[str, Any]) -> MutableMapping[str, Any]:
    """Adds the current OpenTelemetry trace and span ids to a log event."""
    ctx = trace.get_current_span().get_span_context()
    if ctx.is_valid:
        event["trace_id"], event["span_id"] = f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"
    return event


def configure_tracing() -> None:
    import os

    if not os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):
        return
    from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    tp = TracerProvider(resource=Resource.create({"service.name": "orchestrator"}))
    tp.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(tp)


def create_app(s: Settings) -> FastAPI:
    configure_logging()
    configure_tracing()
    HTTPXClientInstrumentor().instrument()
    state: dict = {}

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        db = await Database.open(s.database_url, s.db_pool_max)
        await db.migrate()
        saver = await db.checkpointer()
        keyring = Keyring(s.vault_keyring, s.vault_active)
        idp_http = httpx.AsyncClient(timeout=10)
        tokens = TokenService(http=idp_http, db=db, keyring=keyring, token_endpoint=s.oidc_token_endpoint, client_id=s.client_id,
                              client_auth=s.client_auth, client_secret=s.client_secret, client_key_pem=s.client_key_pem,
                              client_key_id=s.client_key_id, assertion_audience=s.oidc_issuer)
        if s.svid_mode == "files":
            tls = spiffe_context(s.svid_cert_file, s.svid_key_file, s.svid_bundle_file)
            gw = ServiceClient(s.gateway_url, verify=tls, expected_id=s.gateway_spiffe_id)
            bk = ServiceClient(s.bank_url, verify=tls, expected_id=s.bank_spiffe_id)
        else:
            gw = ServiceClient(s.gateway_url, verify=True, expected_id=None)
            bk = ServiceClient(s.bank_url, verify=True, expected_id=None)
        trust = None
        mode = s.effective_delegation_mode
        trust_url = s.trust_url  # set whenever the effective mode is not off
        if mode != "off" and trust_url is not None:
            if s.svid_mode == "files":
                trust_client = ServiceClient(trust_url, verify=tls, expected_id=s.trust_spiffe_id)
            else:
                trust_client = ServiceClient(trust_url, verify=True, expected_id=None)
            trust = TrustAuthority(trust_client)
        else:
            structlog.get_logger().warning("agent delegation is off", configured_mode=s.delegation_mode, trust_url=bool(s.trust_url))
        deps = Deps(tokens=tokens, gateway=Gateway(gw), bank=Bank(bk),
                    brain=LangChainBrain(s.llm_model, s.anthropic_api_key, s.llm_timeout_seconds, s.llm_base_url),
                    approval_ttl=s.approval_ttl_seconds, lookback_days=s.mail_lookback_days,
                    sender_suffixes=rules.parse_suffixes(s.autopay_sender_suffixes),
                    trust=trust, delegation_mode=mode, run_currency=s.run_currency, run_max_amount_minor=s.run_max_amount_minor,
                    renew_margin=s.delegation_renew_margin_seconds)
        tickets = LinkTickets(base64.b64decode(s.link_ticket_key))
        graph = build(saver)
        consumer = Consumer(Dispatcher(graph, deps, db, tickets, s.public_base_url), s.nats_url, s.nats_creds_file, s.max_concurrency)
        app.include_router(linking.router(db=db, tokens=tokens, keyring=keyring, tickets=tickets,
                                          authorize_endpoint=s.oidc_authorize_endpoint, client_id=s.client_id,
                                          redirect_uri=s.link_redirect_uri, issuer=s.oidc_issuer,
                                          jwks=jwt.PyJWKClient(s.oidc_jwks_url, cache_keys=True, lifespan=600)))
        await consumer.start()
        state.update(db=db, consumer=consumer)
        try:
            yield
        finally:
            await consumer.stop()
            for client in (gw, bk):
                await client.aclose()
            if trust is not None:
                await trust.aclose()
            await idp_http.aclose()
            await db.close()

    app = FastAPI(title="mandate-orchestrator", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    FastAPIInstrumentor.instrument_app(app, excluded_urls="healthz,readyz,metrics")

    @app.get("/healthz", status_code=204)
    async def healthz() -> Response:
        return Response(status_code=204)

    @app.get("/readyz")
    async def readyz() -> Response:
        try:
            await state["db"].ping()
        except Exception:
            return Response("database unavailable", status_code=503)
        if not state["consumer"].connected:
            return Response("nats disconnected", status_code=503)
        return Response(status_code=204)

    @app.get("/metrics")
    async def metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return app
