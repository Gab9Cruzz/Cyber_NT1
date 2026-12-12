"""Fase 9: líneas base por dispositivo, informe diario y tareas periódicas del worker."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select

from app.analytics.queries import totals
from app.core.config import Settings
from app.database.session import make_engine, make_sessionmaker
from app.detection.engine import build_engine
from app.detection.iocs import Ioc, IocSet
from app.models.db import Alert, Baseline, Report, TrafficStat
from app.services import baselines
from app.services.reports import day_bounds, generate_daily_report, template_summary
from app.worker.maintenance import baseline_hook, daily_report_hook, default_hooks
from app.worker.pipeline import Pipeline
from app.worker.runner import import_pcap
from tests.conftest import FIXTURES

MAC = "02:00:00:00:00:10"
T0 = datetime(2026, 3, 1, tzinfo=UTC)
MB = 1024 * 1024


def _settings(tmp_path: Path, **extra: Any) -> Settings:
    values: dict[str, Any] = {"timezone": "UTC", "reports_dir": tmp_path / "reports"}
    return Settings(_env_file=None, **(values | extra))


def _hour_row(hour: int, value: int, mac: str = MAC) -> TrafficStat:
    return TrafficStat(
        granularity="hour",
        bucket_start=T0 + timedelta(hours=hour),
        device_mac=mac,
        ip="203.0.113.5",
        protocol="TCP",
        service="HTTPS",
        direction="outbound",
        traffic_scope="internet",
        packets=10,
        bytes=value,
    )


# ---------------------------------------------------------------- líneas base


def test_ewma_update_converges_to_constant() -> None:
    b = Baseline(device_mac=MAC, metric=baselines.METRIC, mean=0.0, variance=0.0, samples=0)
    for _ in range(200):
        baselines.update(b, 1000.0)
    assert b.mean == pytest.approx(1000.0)
    assert b.variance == pytest.approx(0.0, abs=1e-6)
    assert b.samples == 200


async def test_baseline_flags_only_big_deviation_once(db_url: str) -> None:
    engine = make_engine(db_url)
    sm = make_sessionmaker(engine)
    # 30 horas normales (1-2 MB, con algo de variación) y luego 200 MB en una hora.
    normal = [MB + (h % 5) * 200_000 for h in range(30)]
    async with sm() as session, session.begin():
        session.add_all([_hour_row(h, v) for h, v in enumerate(normal)])
        session.add(_hour_row(30, 200 * MB))
        session.add(_hour_row(30, 50_000, mac="02:00:00:00:00:99"))  # otro equipo, sin historial

    now = T0 + timedelta(hours=31, minutes=5)
    async with sm() as session, session.begin():
        found = await baselines.update_baselines(session, now)
    assert [a.device_mac for a in found] == [MAC]
    anomaly = found[0]
    assert anomaly.rule_id == "baseline_anomaly" and anomaly.classification == "suspicious"
    assert anomaly.evidence["hour_bytes"] == 200 * MB
    assert anomaly.evidence["zscore"] >= baselines.Z_THRESHOLD
    assert anomaly.evidence["samples"] == 30

    # Volver a ejecutar no reprocesa horas ya vistas (ni duplica la anomalía).
    async with sm() as session, session.begin():
        assert await baselines.update_baselines(session, now) == []
        stored = await session.get(Baseline, (MAC, baselines.METRIC))
        assert stored is not None and stored.samples == 31
        assert stored.last_bucket is not None
    await engine.dispose()


async def test_small_spike_below_volume_floor_is_ignored(db_url: str) -> None:
    engine = make_engine(db_url)
    sm = make_sessionmaker(engine)
    async with sm() as session, session.begin():
        session.add_all([_hour_row(h, 1000 + h % 3) for h in range(30)])
        session.add(_hour_row(30, 5 * MB))  # z enorme, pero por debajo de 10 MB
    async with sm() as session, session.begin():
        assert await baselines.update_baselines(session, T0 + timedelta(hours=32)) == []
    await engine.dispose()


async def test_baseline_hook_saves_explained_alert(db_url: str) -> None:
    engine = make_engine(db_url)
    sm = make_sessionmaker(engine)
    async with sm() as session, session.begin():
        session.add_all([_hour_row(h, MB + (h % 4) * 100_000) for h in range(30)])
        session.add(_hour_row(30, 300 * MB))
    async with sm() as session, session.begin():
        await baseline_hook(session, (T0 + timedelta(hours=31)).timestamp())
    async with sm() as session:
        alert = await session.scalar(select(Alert))
    assert alert is not None and alert.rule_id == "baseline_anomaly"
    assert MAC in alert.description and "300.0 MB" in alert.description
    assert alert.reason
    await engine.dispose()


# ---------------------------------------------------------------- informe diario


def _read(path: str | None) -> bytes:
    assert path, "el informe debe registrar la ruta del fichero"
    return Path(path).read_bytes()


async def _seed_day(db_url: str) -> None:
    engine = make_engine(db_url)
    sm = make_sessionmaker(engine)
    ioc = IocSet([Ioc("ip", "203.0.113.99", 0.95, "pruebas", "C2 de prueba")])
    for name in ("basic_mix", "beaconing", "port_scan"):
        pipeline = Pipeline(detector=build_engine(Settings(_env_file=None), iocs=ioc))
        await import_pcap(FIXTURES / f"{name}.pcap", ["192.168.1.10"], sm, pipeline)
    await engine.dispose()


async def test_daily_report_files_and_figures(db_url: str, tmp_path: Path) -> None:
    await _seed_day(db_url)
    settings = _settings(tmp_path)
    day = date(2026, 1, 1)
    engine = make_engine(db_url)
    sm = make_sessionmaker(engine)
    async with sm() as session, session.begin():
        report = await generate_daily_report(session, settings, day)
        report_id = report.id
    async with sm() as session:
        start, end = day_bounds(day, settings)
        expected = await totals(session, start, end, "hour")
        stored = await session.get(Report, report_id)
    assert stored is not None and stored.kind == "daily"

    content = json.loads(_read(stored.json_path).decode("utf-8"))
    agg = content["aggregates"]
    assert agg["total_bytes"] == expected["total_bytes"] > 0
    assert agg["upload_bytes"] == expected["upload_bytes"]
    assert agg["alerts_by_classification"].get("malicious", 0) >= 1
    assert content["ai_summary"] is None  # LLM desactivado por defecto: ninguna llamada
    assert "alerta" in content["summary"] and agg["date"] in content["summary"]
    assert stored.summary["malicious"] >= 1

    pdf = _read(stored.pdf_path)
    assert pdf.startswith(b"%PDF-") and b"%%EOF" in pdf[-1024:]

    # Regenerar el mismo día reutiliza la fila (no duplica informes).
    async with sm() as session, session.begin():
        await generate_daily_report(session, settings, day)
    async with sm() as session:
        assert await session.scalar(select(func.count()).select_from(Report)) == 1
    await engine.dispose()


def test_empty_day_summary_suggests_checking_capture() -> None:
    agg = {"date": "2026-01-05", "total_bytes": 0, "alerts": []}
    assert "no se registró tráfico" in template_summary(agg)


async def test_daily_report_hook_runs_once_after_configured_hour(
    db_url: str, tmp_path: Path
) -> None:
    settings = _settings(tmp_path)
    hook = daily_report_hook(settings)
    engine = make_engine(db_url)
    sm = make_sessionmaker(engine)
    before_hour = datetime(2026, 1, 2, 0, 30, tzinfo=UTC).timestamp()  # hora por defecto: 01
    after_hour = datetime(2026, 1, 2, 3, 0, tzinfo=UTC).timestamp()

    async def count() -> int:
        async with sm() as session:
            return int(await session.scalar(select(func.count()).select_from(Report)) or 0)

    async with sm() as session, session.begin():
        await hook(session, before_hour)
    assert await count() == 0
    for _ in range(2):
        async with sm() as session, session.begin():
            await hook(session, after_hour)
    assert await count() == 1
    async with sm() as session:
        report = await session.scalar(select(Report))
    assert report is not None and report.summary["date"] == "2026-01-01"
    assert len(default_hooks(settings)) == 3
    await engine.dispose()
