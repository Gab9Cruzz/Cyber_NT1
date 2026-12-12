"""Cortes de tiempo para las estadísticas: minuto y hora en UTC; día, semana y mes en la zona
horaria configurada (`NS_TIMEZONE`), para que "hoy" signifique lo mismo que para el usuario."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Literal
from zoneinfo import ZoneInfo

Granularity = Literal["minute", "hour", "day"]
SeriesStep = Literal["minute", "hour", "day", "week", "month"]


def floor_minute(ts: float) -> datetime:
    return datetime.fromtimestamp(int(ts // 60) * 60, tz=UTC)


def floor_hour(ts: float) -> datetime:
    return datetime.fromtimestamp(int(ts // 3600) * 3600, tz=UTC)


def floor_day(ts: float, tz: ZoneInfo) -> datetime:
    local = datetime.fromtimestamp(ts, tz=tz)
    midnight = local.replace(hour=0, minute=0, second=0, microsecond=0)
    return midnight.astimezone(UTC)


def floor_step(dt: datetime, step: SeriesStep, tz: ZoneInfo) -> datetime:
    """Inicio del intervalo (minuto, hora, día, semana ISO o mes) que contiene `dt`."""
    if step == "minute":
        return dt.astimezone(UTC).replace(second=0, microsecond=0)
    if step == "hour":
        return dt.astimezone(UTC).replace(minute=0, second=0, microsecond=0)
    local = dt.astimezone(tz).replace(hour=0, minute=0, second=0, microsecond=0)
    if step == "week":
        local -= timedelta(days=local.weekday())
    elif step == "month":
        local = local.replace(day=1)
    return local.astimezone(UTC)


def source_granularity(step: SeriesStep) -> Granularity:
    """Tabla de agregados de la que se lee cada serie."""
    if step == "minute":
        return "minute"
    if step == "hour":
        return "hour"
    return "day"
