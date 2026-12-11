"""Persistencia de alertas con deduplicación: la misma alerta repetida actualiza la abierta."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.models import AlertCandidate
from app.models.db import Alert, utc

ACTIVE_STATUSES = ("open", "acknowledged")
MERGE_WINDOW = timedelta(hours=1)


async def save_alerts(session: AsyncSession, alerts: Sequence[AlertCandidate]) -> list[Alert]:
    saved: list[Alert] = []
    for candidate in alerts:
        first_seen, last_seen = utc(candidate.first_seen), utc(candidate.last_seen)
        existing = await session.scalar(
            select(Alert)
            .where(
                Alert.dedup_key == candidate.dedup_key,
                Alert.status.in_(ACTIVE_STATUSES),
                Alert.last_seen >= first_seen - MERGE_WINDOW,
            )
            .order_by(Alert.last_seen.desc())
            .limit(1)
        )
        if existing is not None:
            existing.last_seen = max(existing.last_seen, last_seen)
            existing.count += candidate.count
            existing.confidence = max(existing.confidence, candidate.confidence)
            existing.severity = candidate.severity
            existing.evidence = candidate.evidence
            existing.description = candidate.description
            existing.reason = candidate.reason
            saved.append(existing)
            continue
        alert = Alert(
            rule_id=candidate.rule_id,
            title=candidate.title[:300],
            behavior=candidate.behavior[:300],
            description=candidate.description,
            reason=candidate.reason,
            classification=candidate.classification,
            severity=candidate.severity,
            confidence=candidate.confidence,
            status="open",
            first_seen=first_seen,
            last_seen=last_seen,
            src_ip=candidate.src_ip,
            dst_ip=candidate.dst_ip,
            dst_port=candidate.dst_port,
            device_mac=candidate.device_mac,
            domain=candidate.domain,
            evidence=candidate.evidence,
            dedup_key=candidate.dedup_key[:300],
            count=candidate.count,
        )
        session.add(alert)
        saved.append(alert)
    await session.flush()
    return saved
