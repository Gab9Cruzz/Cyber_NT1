"""Arranque de la API: `python -m app.api` (host y puerto de la configuración, 127.0.0.1)."""

import uvicorn

from app.core.config import get_settings


def main() -> None:
    settings = get_settings()
    uvicorn.run("app.main:app", host=settings.api_host, port=settings.api_port)


if __name__ == "__main__":
    main()
