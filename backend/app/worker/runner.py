"""Bucles del worker: consumo del stream de Redis (en vivo) e importación de pcaps (offline).

Entrega "al menos una vez": los mensajes del stream se confirman (XACK) solo después de
persistir su resultado. Si el worker cae, al arrancar reprocesa sus mensajes pendientes; en ese
caso raro, parte de las estadísticas de ese intervalo podría contarse dos veces (D-06).
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import cast
from zoneinfo import ZoneInfo

import redis.asyncio as aioredis
from redis.exceptions import ResponseError
from scapy.config import conf
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.capture.fastparse import parse_frame
from app.capture.parser import LocalIdentity, parse_packet
from app.capture.sources import PcapFileSource
from app.core.config import (
    EVENTS_STREAM,
    LIVE_CHANNEL,
    LIVE_LAST_KEY,
    Settings,
)
from app.database import store
from app.database.store import UTC_ZONE
from app.models.events import PacketEvent
from app.worker.pipeline import Detector, Pipeline, PipelineOutput

logger = logging.getLogger("netsentinel.worker")

GROUP = "ns-worker"
FLUSH_INTERVAL = 2.0
READ_COUNT = 2000
OFFLINE_DRAIN_EVERY = 20_000

Hook = Callable[[AsyncSession, float], Awaitable[None]]


async def persist(
    sessionmaker: async_sessionmaker[AsyncSession], output: PipelineOutput, tz: ZoneInfo
) -> None:
    """Guarda en una transacción todo lo que devuelve `Pipeline.drain()`.

    `tz` decide dónde empieza cada día en las estadísticas diarias: llega de la configuración
    del proceso (`NS_TIMEZONE`), nunca de un estado global, para que las pruebas y las
    importaciones sean reproducibles en cualquier equipo.
    """
    async with sessionmaker() as session, session.begin():
        await store.upsert_devices(session, output.devices)
        await store.insert_flows(session, output.flows)
        await store.add_traffic_stats(session, output.stats, tz)
        if output.alerts:
            from app.detection.store import save_alerts

            await save_alerts(session, output.alerts)


def make_pipeline(settings: Settings, sessionmaker: async_sessionmaker[AsyncSession]) -> Pipeline:
    detector: Detector | None = None
    try:
        from app.detection.engine import build_engine

        detector = build_engine(settings)
    except ImportError:  # el motor de detección es opcional en las primeras fases
        detector = None
    return Pipeline(detector=detector)


async def prepare_pipeline(
    pipeline: Pipeline, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    """Carga en el motor de detección el estado persistido (p. ej. dispositivos conocidos)."""
    load_state = getattr(pipeline.detector, "load_state", None)
    if load_state is not None:
        async with sessionmaker() as session:
            await load_state(session)


async def import_pcap(
    path: Path,
    local_ips: list[str],
    sessionmaker: async_sessionmaker[AsyncSession],
    pipeline: Pipeline,
    tz: ZoneInfo = UTC_ZONE,
) -> Pipeline:
    """Procesa un pcap completo y lo persiste (útil para análisis forense y pruebas)."""
    local = LocalIdentity.of(local_ips)
    source = PcapFileSource(path)
    for frame in source.frames():
        try:
            event = parse_frame(frame, local=local, scope=source.scope)
        except Exception:
            # Como PcapReader: una trama que no se puede diseccionar se trata como datos crudos.
            raw = conf.raw_layer(frame.data)
            raw.time, raw.wirelen = frame.ts, frame.wirelen
            event = parse_packet(raw, local=local, scope=source.scope)
        pipeline.process(event)
        if pipeline.processed % OFFLINE_DRAIN_EVERY == 0:
            await persist(sessionmaker, pipeline.drain(), tz)
    await persist(sessionmaker, pipeline.drain(force=True), tz)
    return pipeline


class StreamWorker:
    def __init__(
        self,
        settings: Settings,
        client: aioredis.Redis,
        sessionmaker: async_sessionmaker[AsyncSession],
        pipeline: Pipeline,
        hooks: list[tuple[float, Hook]] | None = None,
    ) -> None:
        self.settings = settings
        self.redis = client
        self.sessionmaker = sessionmaker
        self.pipeline = pipeline
        # Nombre estable: tras un reinicio, el worker recupera sus propios mensajes pendientes.
        self.consumer = f"worker-{socket.gethostname()}"
        self.hooks = hooks or []  # (intervalo en s, corrutina) de mantenimiento
        self._hook_last: dict[int, float] = {}
        self._pending: list[bytes] = []
        self._last_flush = time.monotonic()
        self.stop_event = asyncio.Event()

    async def ensure_group(self) -> None:
        try:
            await self.redis.xgroup_create(EVENTS_STREAM, GROUP, id="0", mkstream=True)
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    async def _read(self, start: str) -> bytes | None:
        """Lee un lote; devuelve el id del último mensaje leído (None si no hubo)."""
        response = await self.redis.xreadgroup(
            GROUP,
            self.consumer,
            {EVENTS_STREAM: start},
            count=READ_COUNT,
            block=None if start != ">" else 1000,
        )
        last: bytes | None = None
        batches = cast(list[tuple[bytes, list[tuple[bytes, dict[bytes, bytes]]]]], response or [])
        for _stream, messages in batches:
            for message_id, fields in messages:
                self._pending.append(message_id)
                last = message_id
                raw = fields.get(b"e") if fields else None
                if raw is None:
                    continue  # mensaje ya confirmado y recortado (pendiente sin datos)
                try:
                    self.pipeline.process(PacketEvent.from_json(raw))
                except (ValueError, TypeError) as exc:
                    logger.warning("Evento descartado (%s): %r", exc, raw[:200])
        return last

    async def flush(self, force: bool = False) -> None:
        output = self.pipeline.drain(now=time.time(), force=force)
        await persist(self.sessionmaker, output, self.settings.tz)
        if self._pending:
            await self.redis.xack(EVENTS_STREAM, GROUP, *self._pending)
            self._pending = []
        live = json.dumps(output.live.as_dict())
        await self.redis.set(LIVE_LAST_KEY, live, ex=30)  # para quien abra el dashboard ahora
        await self.redis.publish(LIVE_CHANNEL, live)
        self._last_flush = time.monotonic()

    async def run_hooks(self) -> None:
        now = time.time()
        for index, (interval, hook) in enumerate(self.hooks):
            if now - self._hook_last.get(index, 0.0) < interval:
                continue
            self._hook_last[index] = now
            try:
                async with self.sessionmaker() as session, session.begin():
                    await hook(session, now)
            except Exception:
                logger.exception("Fallo en la tarea de mantenimiento %s", hook.__name__)

    async def run(self) -> None:
        await self.ensure_group()
        # Primero, los mensajes que este consumidor leyó y no confirmó (caída anterior).
        cursor: bytes | None = b"0"
        while cursor is not None:
            cursor = await self._read(cursor.decode())
        if self._pending:
            logger.info("Recuperados %d mensajes pendientes", len(self._pending))
            await self.flush()
        logger.info("Worker escuchando %s como %s", EVENTS_STREAM, self.consumer)
        while not self.stop_event.is_set():
            await self._read(">")
            if time.monotonic() - self._last_flush >= FLUSH_INTERVAL:
                await self.flush()
                await self.run_hooks()
        await self.flush(force=True)
