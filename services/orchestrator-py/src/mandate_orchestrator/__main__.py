"""mandate-orchestrator [serve|migrate]"""

from __future__ import annotations

import asyncio
import sys


def main() -> None:
    from .config import load, load_migration_database_url

    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if cmd == "migrate":
        from .db import Database

        database_url = load_migration_database_url()

        async def run() -> None:
            db = await Database.open(database_url, 2)
            await db.migrate()
            await db.checkpointer()
            await db.close()

        asyncio.run(run())
        return
    if cmd != "serve":
        sys.exit(f"unknown command {cmd}")
    settings = load()
    import uvicorn

    from .app import create_app

    uvicorn.run(create_app(settings), host=settings.http_host, port=settings.http_port, log_config=None,
                proxy_headers=True, forwarded_allow_ips="*", timeout_graceful_shutdown=25)


if __name__ == "__main__":
    main()
