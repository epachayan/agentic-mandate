"""PostgreSQL access: pool, migrations, identity links, link sessions, event inbox, run locks."""

from __future__ import annotations

import contextlib
import hashlib
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime
from importlib import resources

from psycopg import AsyncConnection
from psycopg_pool import AsyncConnectionPool

_MIGRATION_LOCK = 7_311_942_003


def _lock_key(name: str) -> int:
    """Stable signed 64-bit advisory-lock key for a string."""
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:8], "big", signed=True)


@dataclass(frozen=True, slots=True)
class Link:
    wa_id: str
    subject: str
    sealed_refresh: str
    key_id: str


@dataclass(frozen=True, slots=True)
class LinkSession:
    state: str
    wa_id: str
    verifier: str
    nonce: str
    expires_at: datetime


class Database:
    def __init__(self, pool: AsyncConnectionPool) -> None:
        self.pool = pool
        self._url, self._max = "", 4
        self._saver_pool: AsyncConnectionPool | None = None

    @classmethod
    async def open(cls, url: str, max_size: int = 20) -> Database:
        pool = AsyncConnectionPool(url, min_size=1, max_size=max_size, open=False,
                                   kwargs={"autocommit": True, "prepare_threshold": None})
        await pool.open(wait=True, timeout=30)
        db = cls(pool)
        db._url, db._max = url, max_size
        return db

    async def checkpointer(self):
        """LangGraph's saver needs dict rows; it gets its own small pool on the same database."""
        from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
        from psycopg.rows import dict_row

        self._saver_pool = AsyncConnectionPool(self._url, min_size=1, max_size=self._max, open=False,
                                               kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row})
        await self._saver_pool.open(wait=True, timeout=30)
        saver = AsyncPostgresSaver(self._saver_pool)  # type: ignore[arg-type]
        await saver.setup()
        return saver

    async def close(self) -> None:
        saver_pool = getattr(self, "_saver_pool", None)
        if saver_pool is not None:
            await saver_pool.close()
        await self.pool.close()

    async def migrate(self) -> None:
        async with self.pool.connection() as conn:
            await conn.execute("SELECT pg_advisory_lock(%s)", (_MIGRATION_LOCK,))
            try:
                await conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
                files = sorted((p for p in resources.files("mandate_orchestrator.migrations").iterdir() if p.name.endswith(".sql")), key=lambda p: p.name)
                for f in files:
                    version = f.name.removesuffix(".sql")
                    cur = await conn.execute("SELECT 1 FROM schema_migrations WHERE version = %s", (version,))
                    if await cur.fetchone():
                        continue
                    async with conn.transaction():
                        await conn.execute(f.read_text(encoding="utf-8"))
                        await conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (version,))
            finally:
                await conn.execute("SELECT pg_advisory_unlock(%s)", (_MIGRATION_LOCK,))

    async def ping(self) -> None:
        async with self.pool.connection() as conn:
            await conn.execute("SELECT 1")

    # ---- identity links --------------------------------------------------------------------

    async def link_by_wa_id(self, wa_id: str) -> Link | None:
        async with self.pool.connection() as conn:
            cur = await conn.execute("SELECT wa_id, subject, sealed_refresh, key_id FROM identity_links WHERE wa_id = %s", (wa_id,))
            row = await cur.fetchone()
        return Link(*row) if row else None

    async def link_by_subject(self, subject: str) -> Link | None:
        async with self.pool.connection() as conn:
            cur = await conn.execute("SELECT wa_id, subject, sealed_refresh, key_id FROM identity_links WHERE subject = %s", (subject,))
            row = await cur.fetchone()
        return Link(*row) if row else None

    async def put_link(self, link: Link) -> None:
        async with self.pool.connection() as conn, conn.transaction():
            # One WhatsApp number per account and one account per number: relinking moves both.
            await conn.execute("DELETE FROM identity_links WHERE subject = %s AND wa_id <> %s", (link.subject, link.wa_id))
            await conn.execute(
                """INSERT INTO identity_links (wa_id, subject, sealed_refresh, key_id) VALUES (%s, %s, %s, %s)
                   ON CONFLICT (wa_id) DO UPDATE SET subject = EXCLUDED.subject, sealed_refresh = EXCLUDED.sealed_refresh,
                   key_id = EXCLUDED.key_id, updated_at = now()""",
                (link.wa_id, link.subject, link.sealed_refresh, link.key_id))

    @contextlib.asynccontextmanager
    async def refresh_token_lock(self, subject: str) -> AsyncIterator[AsyncConnection]:
        """Serialises refresh-token use per user across replicas (Keycloak rotates refresh tokens)."""
        async with self.pool.connection() as conn, conn.transaction():
            await conn.execute("SELECT pg_advisory_xact_lock(%s)", (_lock_key("rt:" + subject),))
            yield conn

    @staticmethod
    async def read_sealed(conn: AsyncConnection, subject: str) -> str | None:
        cur = await conn.execute("SELECT sealed_refresh FROM identity_links WHERE subject = %s", (subject,))
        row = await cur.fetchone()
        return row[0] if row else None

    @staticmethod
    async def write_sealed(conn: AsyncConnection, subject: str, sealed: str, key_id: str) -> None:
        await conn.execute("UPDATE identity_links SET sealed_refresh = %s, key_id = %s, updated_at = now() WHERE subject = %s",
                           (sealed, key_id, subject))

    async def unlink(self, subject: str) -> None:
        async with self.pool.connection() as conn:
            await conn.execute("DELETE FROM identity_links WHERE subject = %s", (subject,))

    # ---- link sessions (authorization-code flows in flight) --------------------------------

    async def put_link_session(self, s: LinkSession) -> None:
        async with self.pool.connection() as conn:
            await conn.execute("INSERT INTO link_sessions (state, wa_id, verifier, nonce, expires_at) VALUES (%s, %s, %s, %s, %s)",
                               (s.state, s.wa_id, s.verifier, s.nonce, s.expires_at))

    async def take_link_session(self, state: str) -> LinkSession | None:
        async with self.pool.connection() as conn:
            cur = await conn.execute(
                "DELETE FROM link_sessions WHERE state = %s AND expires_at > now() RETURNING state, wa_id, verifier, nonce, expires_at", (state,))
            row = await cur.fetchone()
        return LinkSession(*row) if row else None

    # ---- event inbox and run locks ---------------------------------------------------------

    async def seen(self, event_id: str) -> bool:
        async with self.pool.connection() as conn:
            cur = await conn.execute("SELECT 1 FROM processed_events WHERE event_id = %s", (event_id,))
            return await cur.fetchone() is not None

    async def mark_seen(self, event_id: str, event_type: str) -> None:
        async with self.pool.connection() as conn:
            await conn.execute("INSERT INTO processed_events (event_id, event_type) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                               (event_id, event_type))

    @contextlib.asynccontextmanager
    async def run_lock(self, run_id: str) -> AsyncIterator[None]:
        """Session-level advisory lock: one event per run at a time, across replicas."""
        async with self.pool.connection() as conn:
            await conn.execute("SELECT pg_advisory_lock(%s)", (_lock_key("run:" + run_id),))
            try:
                yield
            finally:
                await conn.execute("SELECT pg_advisory_unlock(%s)", (_lock_key("run:" + run_id),))

    async def purge(self, days: int = 14) -> None:
        async with self.pool.connection() as conn:
            await conn.execute("DELETE FROM processed_events WHERE processed_at < now() - make_interval(days => %s)", (days,))
            await conn.execute("DELETE FROM link_sessions WHERE expires_at < now()")
