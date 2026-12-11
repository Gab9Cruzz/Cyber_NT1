"""Factory de la aplicación FastAPI."""

from fastapi import FastAPI

from app import __version__
from app.api.v1 import health
from app.core.config import get_settings
from app.core.logging import configure_logging


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    app = FastAPI(
        title="NetSentinel API",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.include_router(health.router, prefix="/api/v1")
    return app


app = create_app()
