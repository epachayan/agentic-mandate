"""mandate-mcp"""

from __future__ import annotations


def main() -> None:
    """Serves until stopped. Start-up fails on a refused setting."""
    import uvicorn

    from .app import create_app
    from .config import load

    settings = load()
    uvicorn.run(create_app(settings), host=settings.http_host, port=settings.http_port, log_config=None, access_log=False,
                timeout_graceful_shutdown=25)


if __name__ == "__main__":
    main()
