"""Punto de entrada del worker: `python -m app.worker`.

Ejemplos:
  python -m app.worker                                   (consume el stream de Redis)
  python -m app.worker --pcap captura.pcap --local-ip 192.168.1.10   (importa un pcap)
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import signal
import sys
from collections.abc import Sequence
from pathlib import Path

import redis.asyncio as aioredis
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

from app import __version__
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.database.session import get_engine, get_sessionmaker

logger = logging.getLogger("netsentinel.worker")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentinel-worker",
        description="Worker de NetSentinel: flujos, estadísticas y alertas.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--pcap", type=Path, help="importa un pcap en lugar de leer Redis")
    parser.add_argument("--local-ip", action="append", default=[], help="IP de este equipo")
    return parser


async def _run(args: argparse.Namespace, settings: Settings) -> int:
    from app.worker.maintenance import default_hooks
    from app.worker.runner import (
        StreamWorker,
        import_pcap,
        make_pipeline,
        prepare_pipeline,
    )

    sessionmaker = get_sessionmaker()
    pipeline = make_pipeline(settings, sessionmaker)
    try:
        await prepare_pipeline(pipeline, sessionmaker)
        if args.pcap:
            local_ips = [*settings.capture_local_ips, *args.local_ip]
            await import_pcap(args.pcap, local_ips, sessionmaker, pipeline, settings.tz)
            logger.info("Importados %d paquetes de %s", pipeline.processed, args.pcap)
            return 0
        client = aioredis.Redis.from_url(settings.redis_url)
        await client.ping()
        worker = StreamWorker(settings, client, sessionmaker, pipeline, default_hooks(settings))
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            # En Windows no existe: Ctrl+C llega como KeyboardInterrupt.
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, worker.stop_event.set)
        try:
            await worker.run()
        finally:
            await client.aclose()
        return 0
    finally:
        await get_engine().dispose()


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    configure_logging(settings.log_level)
    try:
        return asyncio.run(_run(args, settings))
    except KeyboardInterrupt:
        logger.info("Worker detenido")
        return 0
    except RedisError as exc:
        logger.error("No se pudo usar Redis (%s). ¿Está levantada la infraestructura?", exc)
        return 1
    except SQLAlchemyError as exc:
        logger.error(
            "Error de base de datos (%s). ¿Aplicaste las migraciones con "
            "`python -m app.database migrate`?",
            exc,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
