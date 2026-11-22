"""Durability against real Postgres: a run paused for approval survives a full restart.
Needs MANDATE_TEST_PG_URL pointing at an empty database."""

import os
import uuid

import psycopg
import pytest

from mandate_orchestrator.db import Database, Link
from mandate_orchestrator.events.dispatch import run_id_for

from .fakes import SUB, WA, approval_decided, bescom_mail, inbound, payment_status
from .test_workflow import World

URL = os.environ.get("MANDATE_TEST_PG_URL")
pytestmark = pytest.mark.skipif(not URL, reason="MANDATE_TEST_PG_URL not set")


@pytest.fixture
async def fresh_url():
    schema = "t" + uuid.uuid4().hex[:12]
    async with await psycopg.AsyncConnection.connect(URL, autocommit=True) as c:
        await c.execute(f"CREATE SCHEMA {schema}")
    yield f"{URL}{'&' if '?' in URL else '?'}options=-csearch_path%3D{schema}"
    async with await psycopg.AsyncConnection.connect(URL, autocommit=True) as c:
        await c.execute(f"DROP SCHEMA {schema} CASCADE")


async def boot(url: str) -> tuple[World, Database]:
    db = await Database.open(url, 4)
    await db.migrate()
    w = World(saver=await db.checkpointer())
    w.store = db  # real inbox, run locks and identity links
    w.d.store = db
    return w, db


async def test_paused_run_survives_restart(fresh_url):
    w1, db1 = await boot(fresh_url)
    await db1.put_link(Link(WA, SUB, "sealed", "k1"))
    w1.gateway.mail = [bescom_mail("2,450.00")]
    assert await w1.d.handle(inbound("pay bescom")) == "started"
    run = run_id_for("evt_in_1")
    approval = w1.gateway.approvals[f"{run}:approval"]
    intent_hash = (await w1.state(run))["intent_hash"]
    await db1.close()  # process dies while waiting for the human

    w2, db2 = await boot(fresh_url)  # new process: new pools, new graph, same database
    w2.gateway.approvals = w1.gateway.approvals
    assert await w2.d.handle(inbound("pay bescom")) == "duplicate"  # inbox survived
    assert await w2.d.handle(approval_decided(approval, run, "approved", intent_hash)) == "resumed"
    s = await w2.state(run)
    assert s["payment"]["status"] == "accepted" and w2.bank.submit_calls == [f"{run}:payment"]
    p = {**s["payment"], "intent_hash": intent_hash}
    assert await w2.d.handle(payment_status(p, run, "settled", "evt_p")) == "resumed"
    assert (await w2.state(run))["outcome"] == "settled"
    await db2.close()


async def test_identity_link_is_one_to_one(fresh_url):
    db = await Database.open(fresh_url, 2)
    await db.migrate()
    await db.migrate()  # idempotent
    await db.put_link(Link("911", "u1", "s1", "k1"))
    await db.put_link(Link("922", "u1", "s2", "k1"))  # user moved to a new number
    assert await db.link_by_wa_id("911") is None and (await db.link_by_wa_id("922")).subject == "u1"
    await db.put_link(Link("922", "u2", "s3", "k1"))  # number reassigned to another account
    assert await db.link_by_subject("u1") is None and (await db.link_by_subject("u2")).wa_id == "922"
    await db.close()
