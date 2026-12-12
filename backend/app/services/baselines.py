"""Líneas base por dispositivo y anomalías estadísticas (Fase 9).

Para cada dispositivo se mantiene una media y una varianza móviles (EWMA) de los bytes por
hora en que tuvo actividad. Cuando una hora supera claramente su línea base (z-score alto y un
mínimo de volumen) se genera una alerta «sospechosa» de la regla `baseline_anomaly`.
La clasificación la decide esta regla; ninguna IA interviene.

Las horas sin tráfico no actualizan la línea base: mide el volumen típico *cuando el equipo
está activo*, que es lo que interesa para detectar exfiltración o descargas inusuales.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detection.models import AlertCandidate, severity_for
from app.models.db import Baseline, TrafficStat

METRIC = "bytes_hour"
ALPHA = 0.1  # peso de cada hora nueva (≈ memoria de las últimas 10-20 horas activas)
MIN_SAMPLES = 24  # no se juzga a un dispositivo hasta conocer 24 horas activas suyas
Z_THRESHOLD = 4.0
MIN_BYTES = 10 * 1024 * 1024  # por debajo de 10 MB/h no se alerta aunque el z-score sea alto
LOOKBACK = timedelta(hours=48)


def _hour_floor(value: datetime) -> datetime:
    return value.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def update(baseline: Baseline, value: float) -> None:
    """Actualiza media y varianza exponenciales (forma incremental de West/Finch)."""
    if baseline.samples == 0:
        baseline.mean, baseline.variance = value, 0.0
    else:
        delta = value - baseline.mean
        baseline.mean += ALPHA * delta
        baseline.variance = (1 - ALPHA) * (baseline.variance + ALPHA * delta * delta)
    baseline.samples += 1


def zscore(baseline: Baseline, value: float) -> float | None:
    std = math.sqrt(baseline.variance)
    if baseline.samples < MIN_SAMPLES or std <= 0:
        return None
    return (value - baseline.mean) / std


async def update_baselines(session: AsyncSession, now: datetime) -> list[AlertCandidate]:
    """Procesa las horas completas aún no vistas y devuelve las anomalías encontradas."""
    current_hour = _hour_floor(now)
    rows = (
        await session.execute(
            select(TrafficStat.device_mac, TrafficStat.bucket_start, func.sum(TrafficStat.bytes))
            .where(
                TrafficStat.granularity == "hour",
                TrafficStat.device_mac != "",
                TrafficStat.bucket_start >= current_hour - LOOKBACK,
                TrafficStat.bucket_start < current_hour,
            )
            .group_by(TrafficStat.device_mac, TrafficStat.bucket_start)
            .order_by(TrafficStat.bucket_start)
        )
    ).all()
    if not rows:
        return []

    macs = sorted({mac for mac, _, _ in rows})
    baselines = {
        b.device_mac: b
        for b in (
            await session.scalars(
                select(Baseline).where(Baseline.metric == METRIC, Baseline.device_mac.in_(macs))
            )
        ).all()
    }
    anomalies: list[AlertCandidate] = []
    for mac, bucket, total in rows:
        value = float(total or 0)
        bucket = bucket.astimezone(UTC)
        baseline = baselines.get(mac)
        if baseline is None:
            baseline = Baseline(device_mac=mac, metric=METRIC, mean=0.0, variance=0.0, samples=0)
            session.add(baseline)
            baselines[mac] = baseline
        last = baseline.last_bucket.astimezone(UTC) if baseline.last_bucket else None
        if last is not None and bucket <= last:
            continue
        z = zscore(baseline, value)
        if z is not None and z >= Z_THRESHOLD and value >= MIN_BYTES:
            anomalies.append(_candidate(mac, bucket, value, baseline, z))
        update(baseline, value)
        baseline.last_bucket = bucket
    return anomalies


def _candidate(
    mac: str, bucket: datetime, value: float, baseline: Baseline, z: float
) -> AlertCandidate:
    confidence = round(min(0.85, 0.55 + 0.03 * (z - Z_THRESHOLD)), 2)
    std = math.sqrt(baseline.variance)
    return AlertCandidate(
        rule_id="baseline_anomaly",
        title=f"Consumo inusual del dispositivo {mac}",
        behavior="Volumen horario muy superior a su línea base",
        first_seen=bucket.timestamp(),
        last_seen=(bucket + timedelta(hours=1)).timestamp(),
        confidence=confidence,
        severity=severity_for(confidence, "medium"),
        classification="suspicious",
        dedup_key=f"baseline_anomaly:{mac}",
        device_mac=mac,
        evidence={
            "hour_start": bucket.isoformat(),
            "hour_bytes": int(value),
            "baseline_mean": round(baseline.mean, 1),
            "baseline_std": round(std, 1),
            "zscore": round(z, 2),
            "samples": baseline.samples,
        },
    )
