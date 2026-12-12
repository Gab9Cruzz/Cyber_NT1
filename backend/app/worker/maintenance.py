"""Tareas periódicas del worker (retención, líneas base, informes).

Cada tarea es una corrutina `(session, now) -> None` que el StreamWorker ejecuta en su
propia transacción cada cierto intervalo (segundos). Un fallo se registra y no detiene nada.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.detection.store import save_alerts
from app.services.baselines import update_baselines
from app.services.explain import explain
from app.services.reports import generate_daily_report, report_exists
from app.services.retention import purge
from app.services.settings_store import load_settings
from app.worker.runner import Hook

RETENTION_INTERVAL = 3600.0
BASELINE_INTERVAL = 600.0
REPORT_INTERVAL = 600.0


def retention_hook(settings: Settings) -> Hook:
    async def apply_retention(session: AsyncSession, now: float) -> None:
        cfg = await load_settings(session)
        await purge(session, datetime.fromtimestamp(now, UTC), cfg, settings.reports_dir)

    return apply_retention


async def baseline_hook(session: AsyncSession, now: float) -> None:
    anomalies = await update_baselines(session, datetime.fromtimestamp(now, UTC))
    if anomalies:
        await save_alerts(session, [explain(a) for a in anomalies])


def daily_report_hook(settings: Settings) -> Hook:
    async def daily_report(session: AsyncSession, now: float) -> None:
        cfg = await load_settings(session)
        if not cfg.daily_report_enabled:
            return
        local_now = datetime.fromtimestamp(now, UTC).astimezone(settings.tz)
        if local_now.hour < cfg.daily_report_hour:
            return
        yesterday = local_now.date() - timedelta(days=1)
        if await report_exists(session, settings, yesterday):
            return
        await generate_daily_report(session, settings, yesterday)

    return daily_report


def default_hooks(settings: Settings) -> list[tuple[float, Hook]]:
    return [
        (RETENTION_INTERVAL, retention_hook(settings)),
        (BASELINE_INTERVAL, baseline_hook),
        (REPORT_INTERVAL, daily_report_hook(settings)),
    ]
