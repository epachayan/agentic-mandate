"""The HTTP side: the MCP endpoint, its OAuth metadata, health and metrics."""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlsplit

import httpx
import structlog
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from . import protocol, tools
from .auth import Caller, InvalidTokenError, KeySet, KeysUnavailableError, TokenVerifier
from .bank import BankClient, Svid
from .config import Settings

log = structlog.get_logger()
MAX_BODY = 64 * 1024
WELL_KNOWN = "/.well-known/oauth-protected-resource"

CALLS = Counter("mandate_mcp_tool_calls_total", "Tool calls by tool and outcome", ["tool", "outcome"])
REFUSALS = Counter("mandate_mcp_refusals_total", "Requests refused before a tool ran", ["reason"])


class _BodyTooLargeError(Exception):
    pass


async def _body(request: Request) -> bytes:
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_BODY:
            raise _BodyTooLargeError
    return data


class Endpoint:
    """One POST in, one JSON answer out."""

    def __init__(self, s: Settings, verifier: TokenVerifier, bank: BankClient) -> None:
        self._s, self._verifier, self._bank = s, verifier, bank
        url = urlsplit(s.resource_url)
        self.path = url.path or "/"
        self.metadata_path = WELL_KNOWN + self.path.rstrip("/")
        self._metadata_url = f"{url.scheme}://{url.netloc}{self.metadata_path}"

    async def metadata(self, _request: Request) -> Response:
        """Protected resource metadata (RFC 9728): where a client gets a token, and for what."""
        return JSONResponse({"resource": self._s.resource_url, "authorization_servers": [self._s.oidc_issuer],
                             "scopes_supported": sorted({t.scope for t in tools.TOOLS.values()}),
                             "bearer_methods_supported": ["header"], "resource_name": "Mandate payment status"})

    def _challenge(self, status: int, reason: str, scope: str, error: str | None = None) -> Response:
        REFUSALS.labels(reason).inc()
        parts = ([f'error="{error}"'] if error else []) + [f'scope="{scope}"', f'resource_metadata="{self._metadata_url}"']
        return JSONResponse({"error": error or "unauthorized"}, status, headers={"WWW-Authenticate": "Bearer " + ", ".join(parts)})

    def _refuse(self, status: int, reason: str) -> Response:
        REFUSALS.labels(reason).inc()
        return JSONResponse({"error": reason}, status)

    async def __call__(self, request: Request) -> Response:
        origin = request.headers.get("origin")
        if origin is not None and origin not in self._s.origins:  # a web page the user visits (DNS rebinding)
            return self._refuse(403, "origin_not_allowed")
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return self._challenge(401, "no_token", tools.STATUS_SCOPE)
        try:
            caller = await self._verifier.verify(token.strip())
        except InvalidTokenError as e:
            log.info("token refused", reason=str(e))
            return self._challenge(401, "invalid_token", tools.STATUS_SCOPE, "invalid_token")
        except KeysUnavailableError as e:
            log.error("signing keys unavailable", error=str(e))
            return self._refuse(503, "temporarily_unavailable")
        if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json":
            return self._refuse(415, "content_type")
        try:
            message = protocol.parse(await _body(request), request.headers)
            if message.id is None:
                return Response(status_code=202)  # a notification: nothing here acts on one
            return await self._answer(message, caller)
        except _BodyTooLargeError:
            return self._refuse(413, "body_too_large")
        except protocol.RpcError as e:
            REFUSALS.labels("protocol").inc()
            return JSONResponse(e.body(), e.status)

    async def _answer(self, m: protocol.Message, caller: Caller) -> Response:
        if m.method == "server/discover":
            return JSONResponse(protocol.result(m.id, protocol.discovery()))
        if m.method == "tools/list":
            listed = [t.listing() for _, t in sorted(tools.TOOLS.items()) if t.scope in caller.scopes]
            return JSONResponse(protocol.result(m.id, {"tools": listed, "ttlMs": protocol.CACHE_MS, "cacheScope": "private"}))
        if m.method == "tools/call":
            return await self._call(m, caller)
        raise protocol.RpcError(404, protocol.METHOD_NOT_FOUND, "method not found", id=m.id)

    async def _call(self, m: protocol.Message, caller: Caller) -> Response:
        tool = tools.TOOLS.get(m.params["name"])
        if tool is None:
            raise protocol.RpcError(400, protocol.INVALID_PARAMS, "unknown tool", id=m.id)
        if tool.scope not in caller.scopes:
            return self._challenge(403, "insufficient_scope", tool.scope, "insufficient_scope")
        outcome = await tools.call(tool, self._bank, caller, m.params.get("arguments", {}))
        CALLS.labels(tool.name, "error" if outcome.error else "ok").inc()
        log.info("tool called", tool=tool.name, client=caller.client, subject=caller.subject, error=outcome.error)
        body: dict[str, Any]
        if outcome.error is not None:
            body = {"content": [{"type": "text", "text": outcome.error}], "isError": True}
        else:
            text = json.dumps(outcome.data, ensure_ascii=False)
            body = {"content": [{"type": "text", "text": text}], "structuredContent": outcome.data, "isError": False}
        return JSONResponse(protocol.result(m.id, body), headers={"Cache-Control": "no-store"})


def create_app(s: Settings, *, idp_transport: httpx.AsyncBaseTransport | None = None,
               bank_transport: httpx.AsyncBaseTransport | None = None) -> Starlette:
    """The application. The transports replace the network in tests; without them the bank is reached over SPIFFE mTLS."""
    structlog.configure(processors=[structlog.processors.add_log_level, structlog.processors.TimeStamper(fmt="iso"),
                                    structlog.processors.format_exc_info, structlog.processors.JSONRenderer()],
                        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO))
    idp = httpx.AsyncClient(timeout=10, transport=idp_transport)
    keys = KeySet(idp, s.oidc_jwks_url)
    svid = Svid(s.svid_cert_file, s.svid_key_file, s.svid_bundle_file) if bank_transport is None else None
    bank = BankClient(s, idp=idp, svid=svid, transport=bank_transport)
    endpoint = Endpoint(s, TokenVerifier(keys, issuer=s.oidc_issuer, audience=s.audience, clients=s.clients), bank)

    async def healthz(_request: Request) -> Response:
        return Response(status_code=204)

    async def readyz(_request: Request) -> Response:
        try:
            await keys.load()
        except KeysUnavailableError:
            return Response("signing keys unavailable", status_code=503)
        return Response(status_code=204)

    async def metrics(_request: Request) -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        yield
        await bank.aclose()
        await idp.aclose()

    async def mcp(request: Request) -> Response:
        return await endpoint(request)

    return Starlette(lifespan=lifespan, routes=[
        Route(endpoint.path, mcp, methods=["POST"]),  # GET and DELETE get 405: no stream and no session
        *(Route(p, endpoint.metadata, methods=["GET"]) for p in sorted({endpoint.metadata_path, WELL_KNOWN})),
        Route("/healthz", healthz), Route("/readyz", readyz), Route("/metrics", metrics)])
