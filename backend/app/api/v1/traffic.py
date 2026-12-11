"""Estadísticas de consumo: totales, rankings, series y picos (Fase 4)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.analytics.queries import (
    Dimension,
    breakdown,
    detect_peaks,
    pick_granularity,
    series,
    totals,
)
from app.analytics.timebuckets import SeriesStep
from app.api.deps import RangeDep, SessionDep, SettingsDep, UserDep
from app.api.schemas import (
    BreakdownItem,
    BreakdownResponse,
    RangeOut,
    SeriesPoint,
    SeriesResponse,
    TotalsOut,
    TotalsResponse,
)
from app.services.settings_store import retention_for_queries

router = APIRouter(prefix="/traffic", tags=["traffic"])

VISIBILITY_NOTE = (
    "Alcance host_local: cifras del tráfico de este equipo. De otros dispositivos solo se ve lo "
    "que intercambian con él o anuncian por broadcast/multicast (D-04)."
)
DeviceFilter = Annotated[str | None, Query(description="MAC del dispositivo")]


@router.get("/totals")
async def get_totals(
    _: UserDep, session: SessionDep, rng: RangeDep, device: DeviceFilter = None
) -> TotalsResponse:
    """Subida (saliente), bajada (entrante), local frente a Internet."""
    granularity = pick_granularity(rng.start, rng.end, await retention_for_queries(session))
    data = await totals(session, rng.start, rng.end, granularity, device_mac=device)
    return TotalsResponse(
        range=RangeOut(start=rng.start, end=rng.end, granularity=granularity),
        totals=TotalsOut(**data),
        visibility_note=VISIBILITY_NOTE,
    )


@router.get("/breakdown")
async def get_breakdown(
    _: UserDep,
    session: SessionDep,
    rng: RangeDep,
    dimension: Dimension = "protocol",
    limit: Annotated[int, Query(ge=1, le=100)] = 10,
    device: DeviceFilter = None,
) -> BreakdownResponse:
    """Ranking por dispositivo, IP, protocolo, servicio, alcance o dirección."""
    granularity = pick_granularity(rng.start, rng.end, await retention_for_queries(session))
    items = await breakdown(
        session, dimension, rng.start, rng.end, granularity, limit=limit, device_mac=device
    )
    return BreakdownResponse(
        range=RangeOut(start=rng.start, end=rng.end, granularity=granularity),
        dimension=dimension,
        items=[BreakdownItem(**item) for item in items],
    )


@router.get("/series")
async def get_series(
    _: UserDep,
    session: SessionDep,
    settings: SettingsDep,
    rng: RangeDep,
    step: SeriesStep = "hour",
    peak_k: Annotated[float, Query(ge=1.0, le=10.0)] = 3.0,
    device: DeviceFilter = None,
) -> SeriesResponse:
    """Serie temporal por minuto, hora, día, semana o mes, con los picos detectados."""
    points = await series(session, step, rng.start, rng.end, settings.tz, device_mac=device)
    return SeriesResponse(
        range=RangeOut(start=rng.start, end=rng.end, granularity=step),
        step=step,
        points=[SeriesPoint(**p) for p in points],
        peaks=[SeriesPoint(**p) for p in detect_peaks(points, k=peak_k)],
    )
