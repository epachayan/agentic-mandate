"""mandate-orchestrator [serve|migrate]"""

from __future__ import annotations

import asyncio
import sys


def main() -> None:
    from .config import load

    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    settings = load()
    if cmd == "migrate":
        from .db import Database

        async def run() -> None:
            db = await Database.open(settings.database_url, 2)
            await db.migrate()
            await db.checkpointer()
            await db.close()

        asyncio.run(run())
        return
    if cmd != "serve":
        sys.exit(f"unknown command {cmd}")
    import uvicorn

    from .app import create_app

    uvicorn.run(create_app(settings), host=settings.http_host, port=settings.http_port, log_config=None,
                proxy_headers=True, forwarded_allow_ips="*", timeout_graceful_shutdown=25)


if __name__ == "__main__":
    main()
