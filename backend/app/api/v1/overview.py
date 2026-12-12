"""Resumen del dashboard, estado del agente de captura y ajustes."""

from __future__ import annotations

import json
import logging
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, HTTPException, status
from pydantic import ValidationError
from redis.exceptions import RedisError
from sqlalchemy import func, select

from app.analytics.queries import breakdown, pick_granularity, series, totals
from app.analytics.timebuckets import SeriesStep
from app.api.deps import RangeDep, RedisDep, SessionDep, SettingsDep, UserDep
from app.core.config import AGENT_STATUS_KEY, LIVE_LAST_KEY
from app.models.db import Alert, Device
from app.services.settings_store import (
    AppSettings,
    load_settings,
    retention_for_queries,
    save_settings,
)

router = APIRouter(tags=["overview"])
logger = logging.getLogger("netsentinel.api")


async def _redis_json(client: RedisDep, key: str) -> dict[str, Any] | None:
    try:
        raw = await client.get(key)
    except RedisError:
        logger.warning("Redis no disponible al leer %s", key)
        return None
    if raw is None:
        return None
    data: dict[str, Any] = json.loads(raw)
    return data


@router.get("/dashboard/summary")
async def dashboard_summary(
    _: UserDep, session: SessionDep, settings: SettingsDep, client: RedisDep, rng: RangeDep
) -> dict[str, Any]:
    """Todo lo que muestra la página principal en una sola llamada."""
    granularity = pick_granularity(rng.start, rng.end, await retention_for_queries(session))
    step: SeriesStep = "minute" if rng.end - rng.start <= timedelta(hours=6) else "hour"
    if rng.end - rng.start > timedelta(days=14):
        step = "day"
    open_alerts = (
        await session.execute(
            select(Alert.severity, func.count())
            .where(Alert.status.in_(("open", "acknowledged")))
            .group_by(Alert.severity)
        )
    ).all()
    malicious = await session.scalar(
        select(func.count()).where(
            Alert.classification == "malicious", Alert.status.in_(("open", "acknowledged"))
        )
    )
    live = await _redis_json(client, LIVE_LAST_KEY)
    return {
        "range": {"start": rng.start, "end": rng.end, "granularity": granularity, "step": step},
        "totals": await totals(session, rng.start, rng.end, granularity),
        "live": live,
        "active_connections": live["active_flows"] if live else None,
        "devices": int(await session.scalar(select(func.count()).select_from(Device)) or 0),
        "alerts_open": {str(k): int(v) for k, v in open_alerts},
        "alerts_malicious_open": int(malicious or 0),
        "top_devices": await breakdown(session, "device", rng.start, rng.end, granularity, 5),
        "protocols": await breakdown(session, "protocol", rng.start, rng.end, granularity, 8),
        "services": await breakdown(session, "service", rng.start, rng.end, granularity, 8),
        "series": await series(session, step, rng.start, rng.end, settings.tz),
        "capture": await _redis_json(client, AGENT_STATUS_KEY),
    }


@router.get("/capture/status")
async def capture_status(_: UserDep, client: RedisDep) -> dict[str, Any]:
    """Estado publicado por el agente (caduca a los 30 s si el agente no está en marcha)."""
    agent = await _redis_json(client, AGENT_STATUS_KEY)
    return {"running": agent is not None, "agent": agent}


@router.get("/live/last")
async def live_last(_: UserDep, client: RedisDep) -> dict[str, Any]:
    """Últimas métricas en vivo publicadas por el worker (mismo contenido que /ws/live)."""
    return {"live": await _redis_json(client, LIVE_LAST_KEY)}


@router.get("/settings")
async def get_settings_endpoint(
    _: UserDep, session: SessionDep, settings: SettingsDep
) -> dict[str, Any]:
    return {
        "settings": (await load_settings(session)).model_dump(),
        "schema": AppSettings.model_json_schema(),
        "readonly": {
            "api_host": settings.api_host,
            "timezone": settings.timezone,
            "llm_enabled": settings.llm_enabled,
            "visibility_scope": "host_local",
        },
    }


@router.put("/settings")
async def put_settings(body: dict[str, Any], _: UserDep, session: SessionDep) -> dict[str, Any]:
    unknown = set(body) - set(AppSettings.model_fields)
    if unknown:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, f"Ajustes desconocidos: {sorted(unknown)}"
        )
    try:
        saved = await save_settings(session, body)
    except ValidationError as exc:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()],
        ) from exc
    return {"settings": saved.model_dump()}
