"""Consultas de consumo sobre `traffic_stats` (Fase 4).

"Subida" es el tráfico saliente de este equipo y "bajada" el entrante. Con alcance `host_local`
(D-04) estas cifras son las de este equipo; los demás dispositivos solo aportan lo que se ve de
ellos (broadcast, multicast y su tráfico con este equipo).
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analytics.timebuckets import Granularity, SeriesStep, floor_step, source_granularity
from app.models.db import Device, TrafficStat

Dimension = Literal["device", "ip", "protocol", "service", "traffic_scope", "direction"]
_COLUMNS = {
    "device": TrafficStat.device_mac,
    "ip": TrafficStat.ip,
    "protocol": TrafficStat.protocol,
    "service": TrafficStat.service,
    "traffic_scope": TrafficStat.traffic_scope,
    "direction": TrafficStat.direction,
}
MAX_POINTS = 2000


@dataclass(frozen=True, slots=True)
class Retention:
    """Días que se conserva cada granularidad (Fase 8). Decide de qué tabla leer."""

    minute_days: int = 7
    hour_days: int = 90


def pick_granularity(
    start: datetime, end: datetime, retention: Retention | None = None, now: datetime | None = None
) -> Granularity:
    """La granularidad más fina que cubre el rango sin demasiadas filas ni datos ya purgados."""
    retention = retention or Retention()
    now = now or datetime.now(tz=UTC)
    span = end - start
    if span <= timedelta(hours=6) and start >= now - timedelta(days=retention.minute_days):
        return "minute"
    if span <= timedelta(days=31) and start >= now - timedelta(days=retention.hour_days):
        return "hour"
    return "day"


def _sum(column: Any, direction: str | None = None) -> Any:
    if direction is None:
        return func.coalesce(func.sum(column), 0)
    return func.coalesce(
        func.sum(column).filter(TrafficStat.direction == direction), 0
    )  # FILTER (WHERE ...) existe en PostgreSQL y SQLite >= 3.30


def _range(
    granularity: Granularity, start: datetime, end: datetime, device_mac: str | None = None
) -> list[Any]:
    clauses = [
        TrafficStat.granularity == granularity,
        TrafficStat.bucket_start >= start,
        TrafficStat.bucket_start < end,
    ]
    if device_mac is not None:
        clauses.append(TrafficStat.device_mac == device_mac)
    return clauses


async def totals(
    session: AsyncSession,
    start: datetime,
    end: datetime,
    granularity: Granularity,
    device_mac: str | None = None,
) -> dict[str, int]:
    stmt = select(
        _sum(TrafficStat.bytes),
        _sum(TrafficStat.packets),
        _sum(TrafficStat.bytes, "outbound"),
        _sum(TrafficStat.bytes, "inbound"),
        _sum(TrafficStat.bytes, "other"),
        func.coalesce(
            func.sum(TrafficStat.bytes).filter(TrafficStat.traffic_scope == "internet"), 0
        ),
    ).where(*_range(granularity, start, end, device_mac))
    row = (await session.execute(stmt)).one()
    total, packets, up, down, other, internet = (int(v) for v in row)
    return {
        "total_bytes": total,
        "packets": packets,
        "upload_bytes": up,
        "download_bytes": down,
        "other_bytes": other,
        "internet_bytes": internet,
        "local_bytes": total - internet,
    }


async def breakdown(
    session: AsyncSession,
    dimension: Dimension,
    start: datetime,
    end: datetime,
    granularity: Granularity,
    limit: int = 10,
    device_mac: str | None = None,
) -> list[dict[str, Any]]:
    """Ranking por una dimensión, de mayor a menor consumo."""
    column = _COLUMNS[dimension]
    total_bytes = func.sum(TrafficStat.bytes)
    stmt = (
        select(
            column.label("key"),
            func.coalesce(total_bytes, 0),
            _sum(TrafficStat.packets),
            _sum(TrafficStat.bytes, "outbound"),
            _sum(TrafficStat.bytes, "inbound"),
        )
        .where(*_range(granularity, start, end, device_mac))
        .group_by(column)
        .order_by(total_bytes.desc())
        .limit(limit)
    )
    rows = (await session.execute(stmt)).all()
    grand = sum(int(r[1]) for r in rows) or 1
    result = [
        {
            "key": r[0],
            "bytes": int(r[1]),
            "packets": int(r[2]),
            "upload_bytes": int(r[3]),
            "download_bytes": int(r[4]),
            "share": round(int(r[1]) / grand, 4),
        }
        for r in rows
    ]
    if dimension == "device" and result:
        macs = [r["key"] for r in result if r["key"]]
        devices = {
            d.mac: d
            for d in (await session.scalars(select(Device).where(Device.mac.in_(macs)))).all()
        }
        for item in result:
            device = devices.get(item["key"])
            item["hostname"] = device.hostname if device else None
            item["vendor"] = device.vendor if device else None
            item["ips"] = device.ips if device else []
            item["is_local_host"] = device.is_local_host if device else False
    return result


async def series(
    session: AsyncSession,
    step: SeriesStep,
    start: datetime,
    end: datetime,
    tz: ZoneInfo,
    fill: bool = True,
    device_mac: str | None = None,
) -> list[dict[str, Any]]:
    """Serie temporal de subida/bajada agrupada por `step` (minuto ... mes)."""
    granularity = source_granularity(step)
    stmt = (
        select(
            TrafficStat.bucket_start,
            _sum(TrafficStat.bytes),
            _sum(TrafficStat.packets),
            _sum(TrafficStat.bytes, "outbound"),
            _sum(TrafficStat.bytes, "inbound"),
        )
        .where(*_range(granularity, start, end, device_mac))
        .group_by(TrafficStat.bucket_start)
        .order_by(TrafficStat.bucket_start)
    )
    points: dict[datetime, dict[str, Any]] = {}
    for bucket_start, total, packets, up, down in (await session.execute(stmt)).all():
        key = floor_step(bucket_start, step, tz)
        point = points.setdefault(
            key, {"start": key, "bytes": 0, "packets": 0, "upload_bytes": 0, "download_bytes": 0}
        )
        point["bytes"] += int(total)
        point["packets"] += int(packets)
        point["upload_bytes"] += int(up)
        point["download_bytes"] += int(down)
    if fill:
        cursor = floor_step(start, step, tz)
        while cursor < end and len(points) < MAX_POINTS:
            points.setdefault(
                cursor,
                {"start": cursor, "bytes": 0, "packets": 0, "upload_bytes": 0, "download_bytes": 0},
            )
            cursor = _next_step(cursor, step, tz)
    return [points[k] for k in sorted(points)][:MAX_POINTS]


def _next_step(dt: datetime, step: SeriesStep, tz: ZoneInfo) -> datetime:
    if step == "minute":
        return dt + timedelta(minutes=1)
    if step == "hour":
        return dt + timedelta(hours=1)
    local = dt.astimezone(tz)
    if step == "day":
        nxt = (local + timedelta(days=1, hours=2)).replace(hour=0)  # robusto ante cambios de hora
    elif step == "week":
        nxt = (local + timedelta(days=7, hours=2)).replace(hour=0)
    else:
        year, month = (local.year + 1, 1) if local.month == 12 else (local.year, local.month + 1)
        nxt = local.replace(year=year, month=month, day=1)
    return floor_step(nxt, step, tz)


def detect_peaks(
    points: list[dict[str, Any]], k: float = 3.0, min_points: int = 8
) -> list[dict[str, Any]]:
    """Puntos cuyo consumo supera la media en `k` desviaciones típicas (z-score)."""
    values = [p["bytes"] for p in points]
    if len(values) < min_points:
        return []
    mean = statistics.fmean(values)
    stdev = statistics.pstdev(values)
    if stdev == 0:
        return []
    peaks = []
    for point in points:
        z = (point["bytes"] - mean) / stdev
        if z >= k:
            peaks.append(point | {"zscore": round(z, 2), "mean_bytes": round(mean, 1)})
    return peaks
