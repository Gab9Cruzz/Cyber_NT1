"""Capacidad del worker real escribiendo en PostgreSQL (complemento de D-10).

Carga en un stream de Redis aparte N eventos (por defecto 120.000 = 60 s de tráfico a 2.000 pps)
y mide cuánto tarda el `StreamWorker` real en leerlos, procesarlos (flujos, estadísticas y
detección) y persistirlos en una base de datos PostgreSQL temporal (`ns_bench`), con su misma
cadencia de vaciado. Si la capacidad supera la tasa de captura, el worker no se queda atrás.

No toca los datos reales: stream, canal en vivo y base de datos propios, borrados al terminar.

Uso (desde backend/, con la infraestructura levantada y credenciales de PostgreSQL en .env):
  .\\.venv\\Scripts\\python.exe benchmarks\\worker_load.py --events 120000
"""

from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import psutil
import redis
import redis.asyncio as aioredis
from alembic import command
from scapy.utils import RawPcapReader
from sqlalchemy import func, select, text

import app.worker.runner as runner
from app.capture.fastparse import RawFrame, parse_frame
from app.capture.parser import LocalIdentity
from app.core.config import REPO_ROOT, get_settings
from app.database.__main__ import alembic_config
from app.database.session import make_engine, make_sessionmaker
from app.detection.engine import build_engine
from app.detection.iocs import IocSet
from app.models.db import Flow, TrafficStat
from app.worker.pipeline import Pipeline

FIXTURES = REPO_ROOT / "tests" / "fixtures"
BENCH_DB = "ns_bench"
BENCH_STREAM = "ns:bench:worker"
LOCAL = LocalIdentity.of(["192.168.1.10"])


def make_events(n: int, rate: float) -> list[str]:
    frames: list[bytes] = []
    for path in sorted(FIXTURES.glob("*.pcap")):
        with RawPcapReader(str(path)) as reader:
            frames.extend(data for data, _meta in reader)
    start = time.time() - n / rate  # 60 s de tráfico que acaba "ahora"
    return [
        parse_frame(RawFrame(frames[i % len(frames)], start + i / rate), local=LOCAL).to_json()
        for i in range(n)
    ]


async def recreate_database(base_url: str) -> str:
    admin = make_engine(base_url)
    try:
        async with admin.connect() as conn:
            await conn.execution_options(isolation_level="AUTOCOMMIT")
            await conn.execute(text(f"DROP DATABASE IF EXISTS {BENCH_DB}"))
            await conn.execute(text(f"CREATE DATABASE {BENCH_DB}"))
    finally:
        await admin.dispose()
    return base_url.rsplit("/", 1)[0] + f"/{BENCH_DB}"


async def drop_database(base_url: str) -> None:
    admin = make_engine(base_url)
    try:
        async with admin.connect() as conn:
            await conn.execution_options(isolation_level="AUTOCOMMIT")
            await conn.execute(text(f"DROP DATABASE IF EXISTS {BENCH_DB} WITH (FORCE)"))
    finally:
        await admin.dispose()


def sample(stop: threading.Event, cpu: list[float], rss: list[float]) -> None:
    proc = psutil.Process()
    proc.cpu_percent(None)
    while not stop.wait(1.0):
        cpu.append(proc.cpu_percent(None))
        rss.append(proc.memory_info().rss / 2**20)


async def run(n: int, rate: float) -> dict[str, Any]:
    settings = get_settings()
    if not settings.postgres_password.get_secret_value():
        raise SystemExit("Faltan credenciales de PostgreSQL en .env")
    base_url = settings.sqlalchemy_url
    events = make_events(n, rate)
    total_bytes = sum(json.loads(e)["length"] for e in events)

    # Stream y canal propios: el worker real y el dashboard no ven nada de esto.
    vars(runner).update(
        EVENTS_STREAM=BENCH_STREAM,
        LIVE_CHANNEL="ns:bench:live",
        LIVE_LAST_KEY="ns:bench:live:last",
    )
    sync = redis.Redis.from_url(settings.redis_url)
    sync.delete(BENCH_STREAM)
    for i in range(0, n, 5000):
        pipe = sync.pipeline(transaction=False)
        for event in events[i : i + 5000]:
            pipe.xadd(BENCH_STREAM, {"e": event})
        pipe.execute()

    bench_url = await recreate_database(base_url)
    await asyncio.to_thread(command.upgrade, alembic_config(bench_url), "head")
    engine = make_engine(bench_url)
    sessionmaker = make_sessionmaker(engine)
    client = aioredis.Redis.from_url(settings.redis_url)
    pipeline = Pipeline(detector=build_engine(settings, iocs=IocSet([])))
    worker = runner.StreamWorker(settings, client, sessionmaker, pipeline)

    cpu: list[float] = []
    rss: list[float] = []
    stop = threading.Event()
    sampler = threading.Thread(target=sample, args=(stop, cpu, rss), daemon=True)

    async def stop_when_drained() -> None:
        while True:
            await asyncio.sleep(0.5)
            groups = await client.xinfo_groups(BENCH_STREAM)
            if groups and groups[0]["pending"] == 0 and groups[0].get("lag") == 0:
                worker.stop_event.set()
                return

    try:
        sampler.start()
        started = time.perf_counter()
        await asyncio.gather(worker.run(), stop_when_drained())
        elapsed = time.perf_counter() - started
        stop.set()
        sampler.join()
        async with sessionmaker() as session:
            persisted = await session.scalar(
                select(func.sum(TrafficStat.bytes)).where(TrafficStat.granularity == "minute")
            )
            flows = await session.scalar(select(func.count()).select_from(Flow))
    finally:
        await client.aclose()
        await engine.dispose()
        sync.delete(BENCH_STREAM, "ns:bench:live:last")
        sync.close()
        await drop_database(base_url)

    return {
        "events": n,
        "traffic_rate_pps": rate,
        "seconds": round(elapsed, 2),
        "events_per_second": round(n / elapsed),
        "keeps_up": n / elapsed >= rate,
        "headroom": round(n / elapsed / rate, 1),
        "cpu_mean_percent": round(statistics.fmean(cpu), 1) if cpu else None,
        "rss_max_mb": round(max(rss), 1) if rss else None,
        "persisted_bytes_match": int(persisted or 0) == total_bytes,
        "flows_persisted": int(flows or 0),
        "flush_interval_s": runner.FLUSH_INTERVAL,
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Capacidad del worker con PostgreSQL")
    parser.add_argument("--events", type=int, default=120_000)
    parser.add_argument("--rate", type=float, default=2000.0, help="tasa de captura a comparar")
    parser.add_argument("--json-out", type=Path)
    args = parser.parse_args(argv)
    result = asyncio.run(run(args.events, args.rate))
    text_out = json.dumps(result, indent=2, ensure_ascii=False)
    print(text_out)
    if args.json_out:
        args.json_out.write_text(text_out + "\n", encoding="utf-8")
    return 0 if result["keeps_up"] and result["persisted_bytes_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
