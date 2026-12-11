import json
import subprocess
import sys
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import func, or_, select

from app.analytics.queries import breakdown, detect_peaks, pick_granularity, series, totals
from app.analytics.timebuckets import floor_day, floor_step
from app.capture.sources import PcapFileSource
from app.database.session import make_engine, make_sessionmaker
from app.models.db import Device, Flow
from app.worker.pipeline import Pipeline
from app.worker.runner import import_pcap
from tests.conftest import FIXTURES, load_expected

START = datetime(2026, 1, 1, tzinfo=UTC)
END = datetime(2026, 1, 2, tzinfo=UTC)
PCAPS = ["basic_mix", "port_scan", "beaconing", "dns_suspicious"]

# Zona de las pruebas de series: distinta de UTC para que los cortes de día se noten.
TZ = "America/Bogota"


def oracle(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.tshark.json").read_text("utf-8"))
    return data


async def _imported(db_url: str, name: str) -> Any:
    engine = make_engine(db_url)
    sessionmaker = make_sessionmaker(engine)
    await import_pcap(
        FIXTURES / f"{name}.pcap",
        load_expected(name)["local_ips"],
        sessionmaker,
        Pipeline(),
        ZoneInfo(TZ),  # explícita: el resultado no puede depender del .env de quien lo ejecuta
    )
    return engine, sessionmaker


@pytest.mark.parametrize("name", PCAPS)
async def test_statistics_match_tshark(db_url: str, name: str) -> None:
    """Totales por protocolo, dispositivo (MAC), IP y servicio idénticos a los de tshark."""
    expected = oracle(name)
    engine, sessionmaker = await _imported(db_url, name)
    async with sessionmaker() as session:
        total = await totals(session, START, END, "minute")
        by_proto = await breakdown(session, "protocol", START, END, "minute", limit=50)
        by_service = await breakdown(session, "service", START, END, "minute", limit=50)
        devices = (await session.scalars(select(Device))).all()
        by_ip: dict[str, int] = {}
        for ip in expected["bytes_by_ip"]:
            by_ip[ip] = int(
                await session.scalar(
                    select(func.coalesce(func.sum(Flow.bytes_out + Flow.bytes_in), 0)).where(
                        Flow.protocol != "ARP", or_(Flow.src_ip == ip, Flow.dst_ip == ip)
                    )
                )
                or 0
            )
    await engine.dispose()

    assert total["total_bytes"] == expected["total_bytes"]
    assert total["packets"] == expected["frames"]
    assert {r["key"]: r["bytes"] for r in by_proto} == expected["bytes_by_protocol"]
    assert {d.mac: d.bytes_sent + d.bytes_received for d in devices} == expected["bytes_by_mac"]
    assert by_ip == expected["bytes_by_ip"]
    services = {r["key"]: r["bytes"] for r in by_service}
    for service, size in expected["bytes_by_service"].items():
        assert services[service] == size, service


async def test_upload_download_and_scope(db_url: str) -> None:
    expected = load_expected("basic_mix")
    engine, sessionmaker = await _imported(db_url, "basic_mix")
    async with sessionmaker() as session:
        result = await totals(session, START, END, "hour")
    await engine.dispose()

    assert result["upload_bytes"] == expected["bytes_by_direction"]["outbound"]
    assert result["download_bytes"] == expected["bytes_by_direction"]["inbound"]
    assert result["other_bytes"] == expected["bytes_by_direction"]["other"]
    assert result["internet_bytes"] == expected["internet_bytes"]
    assert result["local_bytes"] == expected["total_bytes"] - expected["internet_bytes"]


async def test_series_by_hour_day_week_month(db_url: str) -> None:
    total = load_expected("beaconing")["total_bytes"]
    engine, sessionmaker = await _imported(db_url, "beaconing")
    tz = ZoneInfo(TZ)
    async with sessionmaker() as session:
        hourly = await series(session, "hour", START, END, tz)
        minutely = await series(
            session, "minute", START.replace(hour=10), START.replace(hour=11), tz
        )
        daily = await series(session, "day", START, END, tz)
        weekly = await series(session, "week", START, END, tz)
        monthly = await series(session, "month", START, END, tz)
    await engine.dispose()

    assert len(hourly) == 24
    assert sum(p["bytes"] for p in hourly) == total
    # El pcap (10:00-10:19 UTC) cae entero en las horas 10 UTC.
    assert [p["start"].hour for p in hourly if p["bytes"]] == [10]
    assert sum(p["bytes"] for p in minutely) == total
    pcap = PcapFileSource(FIXTURES / "beaconing.pcap")
    minutes = {int(pkt.time // 60) for pkt in pcap.packets() if pkt is not None}
    assert sum(1 for p in minutely if p["bytes"]) == len(minutes)
    for points in (daily, weekly, monthly):
        assert sum(p["bytes"] for p in points) == total
    # 10:00 UTC = 05:00 en Bogotá: el día local empieza a las 05:00 UTC.
    assert [p["start"] for p in daily if p["bytes"]] == [datetime(2026, 1, 1, 5, tzinfo=UTC)]
    # 00:00 UTC del 1-ene aún es diciembre en Bogotá: la serie mensual empieza en diciembre.
    assert [p["start"] for p in monthly] == [
        datetime(2025, 12, 1, 5, tzinfo=UTC),
        datetime(2026, 1, 1, 5, tzinfo=UTC),
    ]
    assert monthly[1]["bytes"] == total


async def test_device_ranking_includes_names(db_url: str) -> None:
    engine, sessionmaker = await _imported(db_url, "basic_mix")
    async with sessionmaker() as session:
        ranking = await breakdown(session, "device", START, END, "minute")
    await engine.dispose()

    assert ranking[0]["key"] == "02:00:00:00:00:10"
    assert ranking[0]["is_local_host"] is True
    assert ranking == sorted(ranking, key=lambda r: r["bytes"], reverse=True)
    assert abs(sum(r["share"] for r in ranking) - 1) < 0.01


def test_detect_peaks() -> None:
    points = [{"start": i, "bytes": 1000 + (i % 3) * 10} for i in range(30)]
    points[17]["bytes"] = 50_000

    peaks = detect_peaks(points)

    assert [p["start"] for p in peaks] == [17]
    assert peaks[0]["zscore"] > 3
    assert detect_peaks(points[:5]) == []  # pocos datos: sin conclusiones
    assert detect_peaks([{"start": i, "bytes": 5} for i in range(20)]) == []


def test_pick_granularity() -> None:
    now = datetime(2026, 6, 1, tzinfo=UTC)
    hour_ago = datetime(2026, 5, 31, 23, tzinfo=UTC)

    assert pick_granularity(hour_ago, now, now=now) == "minute"
    assert pick_granularity(datetime(2026, 5, 20, tzinfo=UTC), now, now=now) == "hour"
    assert pick_granularity(datetime(2025, 6, 1, tzinfo=UTC), now, now=now) == "day"
    # Datos de hace 30 días: los minutos ya se purgaron, se usan horas aunque el rango sea corto.
    old = datetime(2026, 5, 1, tzinfo=UTC)
    assert pick_granularity(old, old.replace(hour=1), now=now) == "hour"


def test_time_buckets_respect_timezone() -> None:
    tz = ZoneInfo(TZ)
    ts = datetime(2026, 1, 1, 3, 30, tzinfo=UTC).timestamp()  # 31-dic 22:30 en Bogotá

    assert floor_day(ts, tz) == datetime(2025, 12, 31, 5, tzinfo=UTC)
    monday = floor_step(datetime(2026, 1, 1, 12, tzinfo=UTC), "week", tz)
    assert monday == datetime(2025, 12, 29, 5, tzinfo=UTC)  # lunes en Bogotá


def test_stored_oracle_matches_live_tshark() -> None:
    """Si hay tshark (PATH o WSL), el oráculo guardado debe coincidir con una ejecución real."""
    sys.path.insert(0, str(FIXTURES))
    try:
        import tshark_oracle  # type: ignore[import-not-found]
    finally:
        sys.path.pop(0)
    command = tshark_oracle.tshark_command()
    if command is None:
        pytest.skip("tshark no disponible")
    for name in PCAPS:
        try:
            live = tshark_oracle.oracle(FIXTURES / f"{name}.pcap", command)
        except subprocess.CalledProcessError as exc:
            pytest.skip(f"tshark falló: {exc}")
        assert live == oracle(name), name
