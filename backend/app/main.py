"""Factory de la aplicación FastAPI."""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import redis.asyncio as aioredis
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app import __version__
from app.api.v1 import (
    auth,
    export,
    health,
    inventory,
    live,
    overview,
    reports,
    security,
    traffic,
)
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.database.session import make_engine, make_sessionmaker
from app.services.users import ensure_admin

logger = logging.getLogger("netsentinel.api")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
# La web solo carga recursos propios: un script inyectado no se ejecuta ni envía datos fuera.
# Swagger UI (/api/docs) usa scripts en línea y de una CDN, así que queda fuera de la política.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)
# Los ficheros de assets/ llevan un hash en el nombre: pueden cachearse para siempre.
IMMUTABLE_CACHE = "public, max-age=31536000, immutable"


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def create_app(
    settings: Settings | None = None,
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    redis_client: aioredis.Redis | None = None,
) -> FastAPI:
    """Crea la API. Las pruebas inyectan su propia base de datos y Redis."""
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine = None
        if sessionmaker is None:
            engine = make_engine(settings.sqlalchemy_url)
            app.state.sessionmaker = make_sessionmaker(engine)
        else:
            app.state.sessionmaker = sessionmaker
        app.state.redis = redis_client or aioredis.Redis.from_url(settings.redis_url)
        if not _is_loopback(settings.api_host):
            logger.warning(
                "La API escucha en %s: será accesible desde la red (D-08).", settings.api_host
            )
        async with app.state.sessionmaker() as session:
            await ensure_admin(session, settings)
        try:
            yield
        finally:
            if redis_client is None:
                await app.state.redis.aclose()
            if engine is not None:
                await engine.dispose()

    app = FastAPI(
        title="NetSentinel API",
        version=__version__,
        description="Monitoreo de tráfico, consumo y detección de amenazas para una red propia. "
        "Todas las rutas salvo /health y /auth/login requieren `Authorization: Bearer <token>`.",
        docs_url="/api/docs",
        swagger_ui_oauth2_redirect_url="/api/docs/oauth2-redirect",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )
    app.state.settings = settings

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if not request.url.path.startswith("/api/docs"):
            response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        return response

    # Una web maliciosa podría resolver su dominio a 127.0.0.1 (DNS rebinding) y hablar con la
    # API desde el navegador: se rechaza cualquier Host que no sea el esperado.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)

    for router in (
        health.router,
        auth.router,
        overview.router,
        traffic.router,
        inventory.router,
        security.router,
        export.router,
        reports.router,
    ):
        app.include_router(router, prefix="/api/v1")
    app.include_router(live.router)
    if (settings.frontend_dir / "index.html").is_file():
        _serve_frontend(app, settings.frontend_dir.resolve())
    return app


def _serve_frontend(app: FastAPI, root: Path) -> None:
    """Sirve la web compilada; cualquier ruta desconocida devuelve index.html (rutas de React)."""

    @app.api_route("/{path:path}", methods=["GET", "HEAD"], include_in_schema=False)
    async def frontend(path: str) -> FileResponse:
        if path == "api" or path.startswith(("api/", "ws/")):
            raise HTTPException(status_code=404, detail="Not Found")
        target = (root / path).resolve()
        if path and target.is_relative_to(root) and target.is_file():
            headers = {"Cache-Control": IMMUTABLE_CACHE} if path.startswith("assets/") else None
            return FileResponse(target, headers=headers)
        if path.startswith("assets/"):
            # Un asset que no existe es un 404, no la página (no se sirve HTML como script).
            raise HTTPException(status_code=404, detail="Not Found")
        return FileResponse(root / "index.html")


app = create_app()
