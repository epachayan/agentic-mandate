"""Renewed mTLS certificates must retire old bank connection pools."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from test_server import settings

from mandate_mcp.auth import Caller
from mandate_mcp.bank import BankClient


class Client:
    def __init__(self, wait: asyncio.Event | None = None) -> None:
        self.wait = wait
        self.entered = asyncio.Event()
        self.closed = False

    async def get(self, *_args: object, **_kwargs: object) -> httpx.Response:
        self.entered.set()
        if self.wait is not None:
            await self.wait.wait()
        return httpx.Response(200, json={"payments": []})

    async def aclose(self) -> None:
        self.closed = True


class Files:
    changed = False

    def refresh(self) -> bool:
        changed, self.changed = self.changed, False
        return changed


@pytest.mark.asyncio
async def test_rotated_pool_closes_after_its_last_read(monkeypatch: pytest.MonkeyPatch) -> None:
    async with httpx.AsyncClient() as idp:
        bank = BankClient(settings(), idp=idp, svid=None)
        await bank._http.aclose()
        first_done = asyncio.Event()
        first, second = Client(first_done), Client()
        files = Files()
        bank._svid = files  # type: ignore[assignment]
        bank._http = first  # type: ignore[assignment]
        monkeypatch.setattr(bank, "_client", lambda: second)

        async def exchange(_token: str) -> str:
            return "read-only-token"

        monkeypatch.setattr(bank, "_exchange", exchange)
        monkeypatch.setattr(bank, "_check_peer", lambda _response: None)
        caller = Caller("user", "client", frozenset(), "token")
        in_flight = asyncio.create_task(bank.recent(caller))
        await first.entered.wait()
        files.changed = True
        await bank.recent(caller)
        assert not first.closed, "the first read still uses the old certificate"
        first_done.set()
        await in_flight
        assert first.closed, "the old pool is closed once its last read finishes"
        await bank.aclose()
        assert second.closed
