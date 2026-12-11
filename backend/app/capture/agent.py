"""Bucle del agente de captura: fuente -> parser -> lotes -> publicador.

Si la interfaz falla o desaparece, el agente registra el error, publica su estado y reintenta
sin terminar el proceso; solo se detiene ante errores que no se arreglan solos (sin Npcap o sin
permisos), con un mensaje claro.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass

from app import __version__
from app.capture.fastparse import RawFrame, parse_frame
from app.capture.parser import LocalIdentity, parse_packet
from app.capture.publishers import Publisher
from app.capture.sources import CaptureSource, CaptureUnavailableError, InterfaceError
from app.models.events import PacketEvent

logger = logging.getLogger("netsentinel.capture")


@dataclass(slots=True)
class AgentStats:
    packets: int = 0
    bytes: int = 0
    malformed: int = 0
    batches: int = 0
    interface_errors: int = 0
    # Descartados por la fuente (cola llena): cuenta para la pérdida de D-10.
    dropped: int = 0
    state: str = "starting"
    last_error: str | None = None


class CaptureAgent:
    def __init__(
        self,
        source_factory: Callable[[], CaptureSource],
        publisher: Publisher,
        local: LocalIdentity,
        *,
        batch_size: int = 500,
        flush_interval: float = 1.0,
        status_interval: float = 5.0,
        retry_delay: float = 5.0,
        max_retries: int | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.source_factory = source_factory
        self.publisher = publisher
        self.local = local
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self.status_interval = status_interval
        self.retry_delay = retry_delay
        self.max_retries = max_retries
        self.clock = clock
        self.sleep = sleep
        self.stats = AgentStats()
        self._batch: list[PacketEvent] = []
        self._last_flush = clock()
        self._last_status = 0.0
        self._stop = threading.Event()
        self._iface: str | None = None
        self._scope: str | None = None

    def stop(self) -> None:
        self._stop.set()

    def _flush(self) -> None:
        if self._batch:
            self.publisher.publish(self._batch)
            self.stats.batches += 1
            self._batch = []
        self._last_flush = self.clock()

    def _publish_status(self, force: bool = False) -> None:
        now = self.clock()
        if not force and now - self._last_status < self.status_interval:
            return
        self._last_status = now
        status = asdict(self.stats) | {
            "iface": self._iface,
            "scope": self._scope,
            "version": __version__,
            "updated_at": time.time(),
        }
        try:
            self.publisher.set_status(status)
        except Exception:  # el estado es informativo: nunca tumba la captura
            logger.warning("No se pudo publicar el estado del agente", exc_info=True)

    def _consume(self, source: CaptureSource, dropped_before: int) -> None:
        self._iface, self._scope = source.iface, source.scope
        self.stats.state = "capturing"
        self._publish_status(force=True)
        for pkt in source.packets():
            if self._stop.is_set():
                break
            if pkt is not None:
                try:
                    if isinstance(pkt, RawFrame):
                        event = parse_frame(
                            pkt, local=self.local, iface=source.iface, scope=source.scope
                        )
                    else:
                        event = parse_packet(
                            pkt, local=self.local, iface=source.iface, scope=source.scope
                        )
                except Exception:
                    self.stats.malformed += 1
                    logger.debug("Paquete no interpretable", exc_info=True)
                else:
                    self._batch.append(event)
                    self.stats.packets += 1
                    self.stats.bytes += event.length
            if (
                len(self._batch) >= self.batch_size
                or self.clock() - self._last_flush >= self.flush_interval
            ):
                self._flush()
            self.stats.dropped = dropped_before + source.dropped
            self._publish_status()

    def run(self) -> AgentStats:
        """Ejecuta la captura hasta que la fuente se agota (pcap) o se llama a `stop()`."""
        retries = 0
        while not self._stop.is_set():
            source: CaptureSource | None = None
            packets_before, dropped_before = self.stats.packets, self.stats.dropped
            try:
                source = self.source_factory()
                self._consume(source, dropped_before)
                self._flush()
                self.stats.state = "finished"
                break
            except CaptureUnavailableError as exc:
                self._flush()
                self.stats.state, self.stats.last_error = "unavailable", str(exc)
                self._publish_status(force=True)
                raise
            except (InterfaceError, OSError) as exc:
                self._flush()
                if self.stats.packets > packets_before:
                    retries = 0  # la interfaz llegó a funcionar: es un fallo nuevo
                retries += 1
                self.stats.interface_errors += 1
                self.stats.state, self.stats.last_error = "interface_down", str(exc)
                self._publish_status(force=True)
                logger.error("Interfaz no disponible (intento %d): %s", retries, exc)
                if self.max_retries is not None and retries > self.max_retries:
                    raise
                self.sleep(self.retry_delay)
            finally:
                if source is not None:
                    source.close()
                    # El lector cuenta descartes hasta que se cierra: incluir los últimos.
                    self.stats.dropped = dropped_before + source.dropped
        if self._stop.is_set():
            self.stats.state = "stopped"
        self._publish_status(force=True)
        return self.stats
