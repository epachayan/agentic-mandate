"""The Model Context Protocol, version 2026-07-28, as far as a read-only tool server needs it.

Stateless Streamable HTTP: one JSON-RPC message per POST, one JSON answer, no session and no stream. Written by hand
because only three methods are served; the rules come from the specification's pages on versioning, the transport and
tools (docs/decisions.md, ADR D39).
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

VERSION = "2026-07-28"
SERVER_INFO = {"name": "mandate-mcp", "version": "1.0.0"}
INSTRUCTIONS = ("Read-only status of the payments Mandate made for the signed-in user. It cannot pay. "
                "Unless a payment's meaning says it was not paid, do not pay the same bill again.")
CACHE_MS = 300_000
META_VERSION = "io.modelcontextprotocol/protocolVersion"
META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602
HEADER_MISMATCH, UNSUPPORTED_VERSION = -32020, -32022


class RpcError(Exception):
    """A JSON-RPC error and the HTTP status it travels with."""

    def __init__(self, status: int, code: int, message: str, *, id: str | int | None = None, data: Any = None) -> None:
        super().__init__(message)
        self.status, self.code, self.message, self.id, self.data = status, code, message, id, data

    def body(self) -> dict[str, Any]:
        error: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.data is not None:
            error["data"] = self.data
        return {"jsonrpc": "2.0", "id": self.id, "error": error}


@dataclass(frozen=True)
class Message:
    """A checked request, or a notification when id is None."""

    id: str | int | None
    method: str
    params: dict[str, Any]


def _header_text(value: str) -> str | None:
    """A header value, decoded when the client had to send it as =?base64?...?=."""
    if not (value.startswith("=?base64?") and value.endswith("?=")):
        return value
    try:
        return base64.b64decode(value[len("=?base64?"):-2], validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Refuses a repeated member: a proxy that reads the first one and a server that reads the last disagree."""
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("repeated member")
    return out


def parse(body: bytes, headers: Mapping[str, str]) -> Message:
    """The request in body, or RpcError. headers must look names up without regard to case."""
    try:
        raw = json.loads(body, object_pairs_hook=_unique)
    except (ValueError, RecursionError) as e:
        raise RpcError(400, PARSE_ERROR, "the body is not valid JSON") from e
    if not isinstance(raw, dict) or raw.get("jsonrpc") != "2.0" or not isinstance(raw.get("method"), str):
        raise RpcError(400, INVALID_REQUEST, "expected one JSON-RPC 2.0 request")
    rid = raw.get("id")
    if "id" in raw and (isinstance(rid, bool) or not isinstance(rid, str | int)):
        raise RpcError(400, INVALID_REQUEST, "id must be a string or an integer")
    method, params = raw["method"], raw.get("params", {})
    if not isinstance(params, dict):
        raise RpcError(400, INVALID_PARAMS, "params must be an object", id=rid)
    if "id" not in raw:
        return Message(None, method, params)
    if method == "initialize":  # a client of an older version: name the one served here
        raise _unsupported(rid, params.get("protocolVersion"))

    version, declared = headers.get("mcp-protocol-version"), headers.get("mcp-method")
    if version is None or declared is None:
        raise RpcError(400, HEADER_MISMATCH, "MCP-Protocol-Version and Mcp-Method headers are required", id=rid)
    if version != VERSION:
        raise _unsupported(rid, version)
    if declared != method:
        raise RpcError(400, HEADER_MISMATCH, "Mcp-Method does not match the body", id=rid)
    meta = params.get("_meta")
    if not isinstance(meta, dict) or not isinstance(meta.get(META_VERSION), str) or not isinstance(meta.get(META_CAPABILITIES), dict):
        raise RpcError(400, INVALID_PARAMS, f"_meta must hold {META_VERSION} and {META_CAPABILITIES}", id=rid)
    if meta[META_VERSION] != version:
        raise RpcError(400, HEADER_MISMATCH, "MCP-Protocol-Version does not match the body", id=rid)
    if method == "tools/call":
        if not isinstance(params.get("name"), str):
            raise RpcError(400, INVALID_PARAMS, "name must be a string", id=rid)
        if not isinstance(params.get("arguments", {}), dict):
            raise RpcError(400, INVALID_PARAMS, "arguments must be an object", id=rid)
        if _header_text(headers.get("mcp-name", "")) != params["name"]:
            raise RpcError(400, HEADER_MISMATCH, "Mcp-Name is required and must match the body", id=rid)
    return Message(rid, method, params)


def _unsupported(rid: str | int | None, requested: Any) -> RpcError:
    return RpcError(400, UNSUPPORTED_VERSION, "unsupported protocol version", id=rid,
                    data={"supported": [VERSION], "requested": requested if isinstance(requested, str) else None})


def result(rid: str | int | None, body: dict[str, Any]) -> dict[str, Any]:
    """A JSON-RPC answer. Every result of this server is complete: it never asks the client for more."""
    return {"jsonrpc": "2.0", "id": rid, "result": {"resultType": "complete", **body}}


def discovery() -> dict[str, Any]:
    """The answer to server/discover."""
    return {"supportedVersions": [VERSION], "capabilities": {"tools": {}}, "instructions": INSTRUCTIONS, "ttlMs": CACHE_MS,
            "cacheScope": "public", "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO}}
