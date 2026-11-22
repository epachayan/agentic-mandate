"""NATS JetStream pull consumer. One durable consumer per subject; explicit acks; bounded
concurrency; poison messages are terminated and copied to a dead-letter subject."""

from __future__ import annotations

import asyncio
import contextlib

import nats
import structlog
from nats.js.api import AckPolicy, ConsumerConfig, DeliverPolicy
from nats.js.errors import FetchTimeoutError
from prometheus_client import Counter, Histogram

from .dispatch import Dispatcher, PoisonEvent

log = structlog.get_logger()

EVENTS = Counter("mandate_orchestrator_events_total", "Events handled", ["subject", "outcome"])
LATENCY = Histogram("mandate_orchestrator_event_seconds", "Event handling time", ["subject"])

SUBJECTS = {
    "mandate.channel.inbound": "orchestrator-inbound",
    "mandate.approval.decided": "orchestrator-approvals",
    "mandate.payment.status": "orchestrator-payments",
}
DLQ_SUBJECT = "mandate.dlq.orchestrator"


class Consumer:
    def __init__(self, dispatcher: Dispatcher, nats_url: str, creds_file: str | None, concurrency: int) -> None:
        self._dispatcher, self._url, self._creds = dispatcher, nats_url, creds_file
        self._sem = asyncio.Semaphore(concurrency)
        self._nc: nats.NATS | None = None
        self._tasks: set[asyncio.Task] = set()
        self._stop = asyncio.Event()

    @property
    def connected(self) -> bool:
        return self._nc is not None and self._nc.is_connected

    async def start(self) -> None:
        self._nc = await nats.connect(self._url, user_credentials=self._creds, name="orchestrator",
                                      max_reconnect_attempts=-1, reconnect_time_wait=1)
        js = self._nc.jetstream()
        for subject, durable in SUBJECTS.items():
            await js.add_consumer("MANDATE", ConsumerConfig(
                durable_name=durable, filter_subject=subject, ack_policy=AckPolicy.EXPLICIT,
                deliver_policy=DeliverPolicy.ALL, ack_wait=120, max_deliver=10, max_ack_pending=1000,
                backoff=[1, 5, 15, 60, 120, 300, 600, 900, 1800]))
            sub = await js.pull_subscribe(subject, durable=durable, stream="MANDATE")
            self._spawn(self._pull(subject, sub))

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)
        return t

    async def _pull(self, subject: str, sub) -> None:
        while not self._stop.is_set():
            try:
                msgs = await sub.fetch(batch=16, timeout=2)
            except (TimeoutError, FetchTimeoutError):
                continue
            except Exception as e:  # reconnecting, stream briefly unavailable
                log.warning("fetch failed", subject=subject, err=str(e))
                await asyncio.sleep(1)
                continue
            for msg in msgs:
                await self._sem.acquire()
                self._spawn(self._one(subject, msg))

    async def _one(self, subject: str, msg) -> None:
        try:
            with LATENCY.labels(subject).time():
                outcome = await self._dispatcher.handle(msg.data)
            await msg.ack()
            EVENTS.labels(subject, outcome).inc()
        except PoisonEvent as e:
            log.error("poison event terminated", subject=subject, err=str(e))
            with contextlib.suppress(Exception):
                if self._nc is not None:
                    await self._nc.publish(DLQ_SUBJECT, msg.data, headers={"X-Error": str(e)[:200], "X-Subject": subject})
            await msg.term()
            EVENTS.labels(subject, "poison").inc()
        except Exception:
            log.exception("event handling failed; will be redelivered", subject=subject)
            await msg.nak()  # redelivered on the consumer's backoff schedule
            EVENTS.labels(subject, "error").inc()
        finally:
            self._sem.release()

    async def stop(self) -> None:
        self._stop.set()
        for t in list(self._tasks):
            with contextlib.suppress(asyncio.TimeoutError, asyncio.CancelledError):
                await asyncio.wait_for(asyncio.shield(t), timeout=20)
        if self._nc is not None:
            await self._nc.drain()
