"""Retención: borra en lotes los datos más antiguos que lo configurado (Fase 8).

Lo que se conserva lo decide AppSettings (días por tipo de dato). Las alertas solo se
borran cuando están cerradas (resueltas o falso positivo): una alerta abierta nunca se pierde.
Los informes borran también sus ficheros, solo si están dentro de la carpeta de informes.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.db import Alert, Flow, Report, TrafficStat
from app.services.settings_store import AppSettings

logger = logging.getLogger(__name__)

BATCH_SIZE = 5_000
CLOSED_STATUSES = ("resolved", "false_positive")


async def _delete_in_batches(session: AsyncSession, model: Any, *where: Any) -> int:
    """DELETE ... WHERE id IN (SELECT id ... LIMIT n) en bucle: sin bloqueos largos."""
    removed = 0
    while True:
        ids = (await session.scalars(select(model.id).where(*where).limit(BATCH_SIZE))).all()
        if not ids:
            return removed
        await session.execute(delete(model).where(model.id.in_(ids)))
        removed += len(ids)
        if len(ids) < BATCH_SIZE:
            return removed


def _unlink_inside(path_text: str | None, root: Path) -> None:
    if not path_text:
        return
    path = Path(path_text).resolve()
    if not path.is_relative_to(root.resolve()):
        logger.warning("No se borra %s: está fuera de la carpeta de informes", path)
        return
    path.unlink(missing_ok=True)


async def purge(
    session: AsyncSession, now: datetime, cfg: AppSettings, reports_dir: Path
) -> dict[str, int]:
    """Aplica la retención y devuelve cuántas filas se borraron de cada tipo."""
    removed: dict[str, int] = {}
    for granularity, days in (
        ("minute", cfg.retention_minute_days),
        ("hour", cfg.retention_hour_days),
        ("day", cfg.retention_day_days),
    ):
        removed[f"stats_{granularity}"] = await _delete_in_batches(
            session,
            TrafficStat,
            TrafficStat.granularity == granularity,
            TrafficStat.bucket_start < now - timedelta(days=days),
        )
    removed["flows"] = await _delete_in_batches(
        session, Flow, Flow.last_seen < now - timedelta(days=cfg.retention_flows_days)
    )
    removed["alerts"] = await _delete_in_batches(
        session,
        Alert,
        Alert.status.in_(CLOSED_STATUSES),
        Alert.last_seen < now - timedelta(days=cfg.retention_alerts_days),
    )
    old_reports = (
        await session.scalars(
            select(Report).where(
                Report.created_at < now - timedelta(days=cfg.retention_reports_days)
            )
        )
    ).all()
    for report in old_reports:
        _unlink_inside(report.pdf_path, reports_dir)
        _unlink_inside(report.json_path, reports_dir)
        await session.delete(report)
    removed["reports"] = len(old_reports)
    if any(removed.values()):
        logger.info("Retención aplicada: %s", removed)
    return removed
