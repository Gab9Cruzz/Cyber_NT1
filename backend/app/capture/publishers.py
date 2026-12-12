"""Destinos de los eventos del agente: Redis Streams (D-06), JSONL o memoria (pruebas)."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, Protocol, TextIO

import redis

from app.core.config import AGENT_STATUS_KEY, EVENTS_STREAM
from app.models.events import PacketEvent

STATUS_TTL_SECONDS = 30


class Publisher(Protocol):
    def publish(self, events: Sequence[PacketEvent]) -> None: ...
    def set_status(self, status: dict[str, Any]) -> None: ...
    def close(self) -> None: ...


class RedisStreamPublisher:
    """Publica lotes con XADD en un pipeline; el stream se acota con MAXLEN aproximado."""

    def __init__(
        self, client: redis.Redis, stream: str = EVENTS_STREAM, maxlen: int = 200_000
    ) -> None:
        self.client = client
        self.stream = stream
        self.maxlen = maxlen

    def publish(self, events: Sequence[PacketEvent]) -> None:
        if not events:
            return
        pipe = self.client.pipeline(transaction=False)
        for event in events:
            pipe.xadd(self.stream, {"e": event.to_json()}, maxlen=self.maxlen, approximate=True)
        pipe.execute()

    def set_status(self, status: dict[str, Any]) -> None:
        self.client.set(AGENT_STATUS_KEY, json.dumps(status), ex=STATUS_TTL_SECONDS)

    def close(self) -> None:
        self.client.close()


class JsonlPublisher:
    """Escribe un evento JSON por línea (útil sin Redis o para inspeccionar una captura)."""

    def __init__(self, out: TextIO) -> None:
        self.out = out

    def publish(self, events: Sequence[PacketEvent]) -> None:
        for event in events:
            self.out.write(event.to_json() + "\n")
        self.out.flush()

    def set_status(self, status: dict[str, Any]) -> None:
        """El estado solo se publica en Redis."""

    def close(self) -> None:
        self.out.flush()


class MemoryPublisher:
    """Acumula eventos en memoria (pruebas)."""

    def __init__(self) -> None:
        self.events: list[PacketEvent] = []
        self.batches = 0
        self.statuses: list[dict[str, Any]] = []

    def publish(self, events: Sequence[PacketEvent]) -> None:
        if events:
            self.batches += 1
            self.events.extend(events)

    def set_status(self, status: dict[str, Any]) -> None:
        self.statuses.append(status)

    def close(self) -> None:
        """Nada que liberar."""
