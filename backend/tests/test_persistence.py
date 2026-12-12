import os

import pytest
from sqlalchemy import func, inspect, select, text

from app.database.session import make_engine, make_sessionmaker
from app.models.db import Device, Flow, TrafficStat
from app.worker.pipeline import Pipeline
from app.worker.runner import import_pcap
from tests.conftest import FIXTURES, load_expected, migrate

MINUTE = TrafficStat.granularity == "minute"
EXPECTED_TABLES = {"devices", "flows", "traffic_stats", "alembic_version"}


async def test_migrations_from_scratch_create_schema(db_url: str) -> None:
    engine = make_engine(db_url)
    async with engine.connect() as conn:
        tables = await conn.run_sync(lambda c: set(inspect(c).get_table_names()))
    await engine.dispose()

    assert tables >= EXPECTED_TABLES


async def test_import_pcap_persists_devices_flows_and_stats(db_url: str) -> None:
    expected = load_expected("basic_mix")
    engine = make_engine(db_url)
    sessionmaker = make_sessionmaker(engine)

    await import_pcap(FIXTURES / "basic_mix.pcap", expected["local_ips"], sessionmaker, Pipeline())

    async with sessionmaker() as session:
        devices = (await session.scalars(select(Device))).all()
        flow_count = await session.scalar(select(func.count()).select_from(Flow))
        total_bytes = await session.scalar(select(func.sum(TrafficStat.bytes)).where(MINUTE))
        total_packets = await session.scalar(select(func.sum(TrafficStat.packets)).where(MINUTE))
        peer = await session.scalar(select(Device).where(Device.mac == "02:00:00:00:00:20"))
    await engine.dispose()

    assert sorted(d.mac for d in devices) == sorted(expected["devices_by_mac"])
    assert flow_count == expected["flows"]
    assert total_bytes == expected["total_bytes"]
    assert total_packets == expected["total_packets"]
    assert peer is not None and peer.hostname == "laptop-ana"


async def test_reimport_accumulates_device_counters(db_url: str) -> None:
    engine = make_engine(db_url)
    sessionmaker = make_sessionmaker(engine)
    for _ in range(2):
        await import_pcap(FIXTURES / "port_scan.pcap", ["192.168.1.10"], sessionmaker, Pipeline())

    async with sessionmaker() as session:
        total = await session.scalar(select(func.sum(TrafficStat.bytes)).where(MINUTE))
        host = await session.scalar(select(Device).where(Device.mac == "02:00:00:00:00:10"))
    await engine.dispose()

    assert total == 2 * load_expected("port_scan")["total_bytes"]
    assert host is not None and host.packets_sent == 2 * 100


def _postgres_url() -> str | None:
    if os.environ.get("NS_SKIP_INTEGRATION"):
        return None
    from app.core.config import get_settings

    settings = get_settings()
    return settings.sqlalchemy_url if settings.postgres_password.get_secret_value() else None


@pytest.mark.integration
async def test_migrations_on_real_postgres() -> None:
    """Crea una base de datos vacía en el PostgreSQL de docker-compose y migra desde cero."""
    url = _postgres_url()
    if url is None:
        pytest.skip("sin credenciales de PostgreSQL en .env")
    admin = make_engine(url)
    try:
        async with admin.connect() as conn:
            await conn.execution_options(isolation_level="AUTOCOMMIT")
            await conn.execute(text("DROP DATABASE IF EXISTS ns_migration_test"))
            await conn.execute(text("CREATE DATABASE ns_migration_test"))
    except OSError as exc:
        pytest.skip(f"PostgreSQL no disponible: {exc}")
    finally:
        await admin.dispose()

    test_url = url.rsplit("/", 1)[0] + "/ns_migration_test"
    import asyncio

    await asyncio.to_thread(migrate, test_url)
    engine = make_engine(test_url)
    sessionmaker = make_sessionmaker(engine)
    await import_pcap(FIXTURES / "basic_mix.pcap", ["192.168.1.10"], sessionmaker, Pipeline())
    async with engine.connect() as conn:
        tables = await conn.run_sync(lambda c: set(inspect(c).get_table_names()))
        total = (await conn.execute(select(func.sum(TrafficStat.bytes)).where(MINUTE))).scalar()
    await engine.dispose()

    assert tables >= EXPECTED_TABLES
    assert total == load_expected("basic_mix")["total_bytes"]
