"""Descarga de datos en CSV, JSON o PDF (Fase 8)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query, Response
from sqlalchemy import select

from app.analytics.queries import pick_granularity
from app.api.deps import RangeDep, SessionDep, UserDep
from app.api.v1.inventory import flow_filters
from app.models.db import Alert, Device, Flow, TrafficStat
from app.services.export import (
    COLUMNS,
    MAX_ROWS,
    MEDIA_TYPES,
    Dataset,
    ExportFormat,
    render,
    row_dict,
)
from app.services.settings_store import retention_for_queries

router = APIRouter(tags=["export"])


@router.get("/export/{dataset}")
async def export_dataset(
    dataset: Dataset,
    _: UserDep,
    session: SessionDep,
    rng: RangeDep,
    format_: Annotated[ExportFormat, Query(alias="format")] = "csv",
    ip: Annotated[str | None, Query(max_length=45)] = None,
    port: Annotated[int | None, Query(ge=0, le=65535)] = None,
    protocol: Annotated[str | None, Query(max_length=10)] = None,
    service: Annotated[str | None, Query(max_length=40)] = None,
    scope: Literal["local", "internet"] | None = None,
    direction: Literal["inbound", "outbound", "other"] | None = None,
    device: Annotated[str | None, Query(max_length=17)] = None,
    domain: Annotated[str | None, Query(max_length=253)] = None,
) -> Response:
    """Exporta flujos, alertas o estadísticas del periodo, o el inventario de dispositivos.

    Los filtros de flujos son los mismos que en /flows. Máximo 100 000 filas (cabecera
    `X-Truncated: true` si hay más); el PDF muestra las 1 000 primeras.
    """
    columns = COLUMNS[dataset]
    stmt: Any
    if dataset == "flows":
        clauses = flow_filters(
            ip, port, protocol, service, scope, direction, device, domain, rng.start, rng.end
        )
        stmt = select(Flow).where(*clauses).order_by(Flow.first_seen.desc(), Flow.id.desc())  # type: ignore[arg-type]
    elif dataset == "alerts":
        stmt = (
            select(Alert)
            .where(Alert.last_seen >= rng.start, Alert.first_seen < rng.end)
            .order_by(Alert.last_seen.desc(), Alert.id.desc())
        )
    elif dataset == "devices":
        stmt = select(Device).order_by(Device.last_seen.desc(), Device.id)
    else:
        granularity = pick_granularity(rng.start, rng.end, await retention_for_queries(session))
        stat_clauses: list[Any] = [
            TrafficStat.granularity == granularity,
            TrafficStat.bucket_start >= rng.start,
            TrafficStat.bucket_start < rng.end,
        ]
        if device:
            stat_clauses.append(TrafficStat.device_mac == device.lower())
        stmt = (
            select(TrafficStat)
            .where(*stat_clauses)
            .order_by(TrafficStat.bucket_start, TrafficStat.id)
        )

    items = (await session.scalars(stmt.limit(MAX_ROWS + 1))).all()
    truncated = len(items) > MAX_ROWS
    rows = [row_dict(obj, columns) for obj in items[:MAX_ROWS]]
    now = datetime.now(UTC)
    meta = {
        "start": None if dataset == "devices" else rng.start,
        "end": None if dataset == "devices" else rng.end,
        "generated_at": now,
        "truncated": truncated,
    }
    body = render(dataset, format_, rows, meta)
    filename = f"netsentinel-{dataset}-{now:%Y%m%d-%H%M%S}.{format_}"
    return Response(
        content=body,
        media_type=MEDIA_TYPES[format_],
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Truncated": "true" if truncated else "false",
            "Cache-Control": "no-store",
        },
    )
