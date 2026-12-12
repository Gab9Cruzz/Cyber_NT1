"""Retención (Fase 8): borra lo antiguo en lotes, nunca alertas abiertas ni ficheros ajenos."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select

from app.database.session import make_engine, make_sessionmaker
from app.models.db import Alert, Flow, Report, TrafficStat
from app.services import retention
from app.services.retention import purge
from app.services.settings_store import AppSettings
from app.worker.pipeline import Pipeline
from app.worker.runner import import_pcap
from tests.conftest import FIXTURES

DATA_DAY = datetime(2026, 1, 1, tzinfo=UTC)


async def _seed(db_url: str) -> None:
    engine = make_engine(db_url)
    sm = make_sessionmaker(engine)
    await import_pcap(FIXTURES / "basic_mix.pcap", ["192.168.1.10"], sm, Pipeline())
    await engine.dispose()


async def _count(session: object, model: object, *where: object) -> int:
    return int(await session.scalar(select(func.count()).select_from(model).where(*where)))  # type: ignore[attr-defined, arg-type]


async def test_recent_data_is_kept(db_url: str, tmp_path: Path) -> None:
    await _seed(db_url)
    engine = make_engine(db_url)
    async with make_sessionmaker(engine)() as session, session.begin():
        removed = await purge(session, DATA_DAY + timedelta(days=1), AppSettings(), tmp_path)
    assert sum(removed.values()) == 0
    await engine.dispose()


async def test_old_data_removed_by_granularity(
    db_url: str, tmp_path: Path, monkeypatch: object
) -> None:
    await _seed(db_url)
    monkeypatch.setattr(retention, "BATCH_SIZE", 3)  # type: ignore[attr-defined]  # fuerza varios lotes
    engine = make_engine(db_url)
    sm = make_sessionmaker(engine)
    async with sm() as session:
        before = {
            g: await _count(session, TrafficStat, TrafficStat.granularity == g)
            for g in ("minute", "hour", "day")
        }
        flows = await _count(session, Flow)
    assert all(before.values()) and flows > 0

    # 10 días después: con la retención por defecto (7/90/730, flujos 30) solo caen los minutos.
    async with sm() as session, session.begin():
        removed = await purge(session, DATA_DAY + timedelta(days=10), AppSettings(), tmp_path)
    assert removed["stats_minute"] == before["minute"]
    assert removed["stats_hour"] == removed["stats_day"] == removed["flows"] == 0

    # 100 días después caen también las horas y los flujos; los días se conservan.
    async with sm() as session, session.begin():
        removed = await purge(session, DATA_DAY + timedelta(days=100), AppSettings(), tmp_path)
    assert removed["stats_hour"] == before["hour"] and removed["flows"] == flows
    async with sm() as session:
        assert await _count(session, TrafficStat, TrafficStat.granularity == "day") == before["day"]
        assert await _count(session, Flow) == 0
    await engine.dispose()


async def test_only_closed_alerts_and_own_report_files_are_deleted(
    db_url: str, tmp_path: Path
) -> None:
    engine = make_engine(db_url)
    sm = make_sessionmaker(engine)
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    inside = reports_dir / "old.json"
    inside.write_text("{}")
    outside = tmp_path / "ajeno.json"
    outside.write_text("{}")
    old = DATA_DAY - timedelta(days=400)

    def alert(status: str, key: str) -> Alert:
        return Alert(
            rule_id="port_scan",
            title="t",
            behavior="b",
            description="d",
            reason="r",
            classification="suspicious",
            severity="medium",
            confidence=0.7,
            status=status,
            first_seen=old,
            last_seen=old,
            dedup_key=key,
            evidence={},
            count=1,
        )

    async with sm() as session, session.begin():
        session.add_all([alert("open", "a"), alert("resolved", "b"), alert("false_positive", "c")])
        session.add(
            Report(
                kind="daily",
                period_start=old,
                period_end=old,
                created_at=old,
                json_path=str(inside),
                pdf_path=str(outside),
            )
        )
    async with sm() as session, session.begin():
        removed = await purge(session, DATA_DAY, AppSettings(), reports_dir)
    assert removed["alerts"] == 2 and removed["reports"] == 1
    async with sm() as session:
        statuses = (await session.scalars(select(Alert.status))).all()
    assert statuses == ["open"]  # una alerta abierta nunca se borra
    assert not inside.exists()
    assert outside.exists()  # fuera de la carpeta de informes: no se toca
    await engine.dispose()
