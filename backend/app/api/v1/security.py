"""Alertas de seguridad y resumen del motor de detección (Fase 5)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import func, or_, select

from app.api.deps import PageDep, RangeDep, SessionDep, UserDep
from app.api.schemas import AlertOut, AlertUpdate, Paginated
from app.detection.catalog import RULES
from app.detection.models import CLASSIFICATION_LABELS
from app.models.db import Alert

router = APIRouter(tags=["security"])

Status = Literal["open", "acknowledged", "resolved", "false_positive"]
Classification = Literal["normal", "suspicious", "malicious"]
Severity = Literal["low", "medium", "high", "critical"]


def alert_out(alert: Alert) -> AlertOut:
    out = AlertOut.model_validate(alert)
    out.classification_label = CLASSIFICATION_LABELS.get(alert.classification, alert.classification)
    return out


@router.get("/alerts")
async def list_alerts(
    _: UserDep,
    session: SessionDep,
    page: PageDep,
    rng: RangeDep,
    status_: Annotated[list[Status] | None, Query(alias="status")] = None,
    classification: list[Classification] | None = Query(default=None),  # noqa: B008
    severity: list[Severity] | None = Query(default=None),  # noqa: B008
    rule: Annotated[str | None, Query(max_length=40)] = None,
    ip: Annotated[str | None, Query(max_length=45)] = None,
    device: Annotated[str | None, Query(max_length=17)] = None,
) -> Paginated[AlertOut]:
    """Alertas del rango (por última actividad), con filtros y paginación."""
    clauses: list[Any] = [Alert.last_seen >= rng.start, Alert.first_seen < rng.end]
    if status_:
        clauses.append(Alert.status.in_(status_))
    if classification:
        clauses.append(Alert.classification.in_(classification))
    if severity:
        clauses.append(Alert.severity.in_(severity))
    if rule:
        clauses.append(Alert.rule_id == rule)
    if ip:
        clauses.append(or_(Alert.src_ip == ip, Alert.dst_ip == ip))
    if device:
        clauses.append(Alert.device_mac == device.lower())
    stmt = select(Alert).where(*clauses)
    total = await session.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = (
        await session.scalars(
            stmt.order_by(Alert.last_seen.desc(), Alert.id.desc())
            .offset(page.offset)
            .limit(page.page_size)
        )
    ).all()
    return Paginated[AlertOut](
        items=[alert_out(a) for a in rows],
        total=int(total or 0),
        page=page.page,
        page_size=page.page_size,
    )


@router.get("/alerts/{alert_id}")
async def get_alert(alert_id: int, _: UserDep, session: SessionDep) -> AlertOut:
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alerta no encontrada")
    return alert_out(alert)


@router.patch("/alerts/{alert_id}")
async def update_alert(
    alert_id: int, body: AlertUpdate, _: UserDep, session: SessionDep
) -> AlertOut:
    """Cambia el estado (reconocer, resolver, falso positivo) o añade notas."""
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Alerta no encontrada")
    if body.status is not None:
        alert.status = body.status
    if body.notes is not None:
        alert.notes = body.notes
    await session.commit()
    await session.refresh(alert)
    return alert_out(alert)


@router.get("/detection/summary")
async def detection_summary(_: UserDep, session: SessionDep, rng: RangeDep) -> dict[str, Any]:
    """Recuento de alertas por clasificación, severidad, estado y regla en el rango."""
    in_range = [Alert.last_seen >= rng.start, Alert.first_seen < rng.end]

    async def grouped(column: Any) -> dict[str, int]:
        rows = (
            await session.execute(select(column, func.count()).where(*in_range).group_by(column))
        ).all()
        return {str(k): int(v) for k, v in rows}

    by_rule = await grouped(Alert.rule_id)
    return {
        "range": {"start": rng.start, "end": rng.end},
        "by_classification": await grouped(Alert.classification),
        "by_severity": await grouped(Alert.severity),
        "by_status": await grouped(Alert.status),
        "rules": [rule | {"alerts": by_rule.get(rule["id"], 0)} for rule in RULES],
        "classification_labels": CLASSIFICATION_LABELS,
    }
