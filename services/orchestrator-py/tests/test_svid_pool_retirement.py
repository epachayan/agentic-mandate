"""A renewed SVID must not keep one connection pool per certificate forever."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from mandate_orchestrator.clients.base import ServiceClient


class Client:
    def __init__(self, wait: asyncio.Event | None = None) -> None:
        self.wait = wait
        self.entered = asyncio.Event()
        self.closed = False

    async def request(self, *_args: object, **_kwargs: object) -> httpx.Response:
        self.entered.set()
        if self.wait is not None:
            await self.wait.wait()
        return httpx.Response(200, json={})

    async def aclose(self) -> None:
        self.closed = True


class Files:
    def __init__(self) -> None:
        self.context = object()

    def current(self) -> object:
        return self.context


@pytest.mark.asyncio
async def test_rotated_pool_closes_after_its_last_request(monkeypatch: pytest.MonkeyPatch) -> None:
    service = ServiceClient("https://bank.test", verify=True, expected_id=None)
    await service.http.aclose()
    first_done = asyncio.Event()
    first, second = Client(first_done), Client()
    files = Files()
    service._svid = files  # type: ignore[assignment]
    service._tls = files.context  # type: ignore[assignment]
    service.http = first  # type: ignore[assignment]
    monkeypatch.setattr(service, "_client", lambda: second)
    in_flight = asyncio.create_task(service.request("GET", "/", token="t"))
    await first.entered.wait()
    files.context = object()
    await service.request("GET", "/", token="t")
    assert not first.closed, "a request still uses the old certificate"
    first_done.set()
    await in_flight
    assert first.closed, "the retired pool is closed after its final request"
    await service.aclose()
    assert second.closed
