"""Medición del objetivo de recursos del agente de captura (D-10).

Emula la ruta de captura en vivo sin Npcap:
- un hilo "sniffer" reconstruye cada paquete desde sus bytes con Scapy (la misma disección que
  hace `AsyncSniffer` en el agente real) y lo entrega a la cola acotada de `LiveCaptureSource`
  a una tasa fija, por el mismo método `_enqueue` que usa el sniffer;
- el `CaptureAgent` real interpreta, agrupa y publica en el **Redis real**, pero en un stream
  aparte (`ns:bench:events`) que se borra al terminar, para no mezclarlo con datos reales;
- un muestreador con psutil lee CPU y RSS del proceso cada segundo.

Lo que NO mide: el coste del driver Npcap ni de la lectura de la tarjeta (pendiente P-03).

Además mide la capacidad de CPU del worker (flujos, estadísticas y detección, sin base de datos).

Uso (desde backend/, con la infraestructura levantada):
  .\\.venv\\Scripts\\python.exe benchmarks\\agent_load.py --rate 2000 --duration 60
"""

from __future__ import annotations

import argparse
import json
import platform
import queue
import statistics
import threading
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil
import redis
from scapy.layers.l2 import Ether
from scapy.packet import Packet
from scapy.utils import RawPcapReader

from app.capture.agent import CaptureAgent
from app.capture.fastparse import RawFrame, parse_frame
from app.capture.parser import LocalIdentity
from app.capture.publishers import RedisStreamPublisher
from app.capture.sources import LiveCaptureSource
from app.core.config import REPO_ROOT, Settings, get_settings
from app.detection.engine import build_engine
from app.detection.iocs import IocSet
from app.models.events import PacketEvent
from app.worker.pipeline import Pipeline

FIXTURES = REPO_ROOT / "tests" / "fixtures"
BENCH_STREAM = "ns:bench:events"
LOCAL = LocalIdentity.of(["192.168.1.10"])
TARGET = {"cpu_percent": 15.0, "rss_mb": 150.0, "loss_percent": 1.0}  # D-10


def load_frames() -> list[bytes]:
    """Bytes de todas las tramas de los fixtures (mezcla de TCP, UDP, DNS, TLS, ICMP, ARP)."""
    frames: list[bytes] = []
    for path in sorted(FIXTURES.glob("*.pcap")):
        with RawPcapReader(str(path)) as reader:
            frames.extend(data for data, _meta in reader)
    return frames


class PacedLiveSource(LiveCaptureSource):
    """`LiveCaptureSource` alimentada por un hilo a tasa fija en lugar de por Npcap.

    - mode="raw": el hilo entrega `RawFrame` como el lector real (`recv_raw`); el agente usa el
      parser ligero. Es la ruta actual.
    - mode="scapy": el hilo disecciona cada trama con Scapy, como hacía `AsyncSniffer` (la ruta
      anterior), para comparar con la misma herramienta.
    """

    def __init__(self, frames: Sequence[bytes], rate: float, duration: float, mode: str):
        super().__init__("bench0")
        self.frames = frames
        self.rate = rate
        self.mode = mode
        self.total = int(rate * duration)
        self.sent = 0
        self.started = threading.Event()
        self.done = threading.Event()
        self.produce_seconds = 0.0
        self._items: queue.Queue[Packet | RawFrame] = queue.Queue(maxsize=50_000)

    def _put(self, item: Packet | RawFrame) -> None:
        try:
            self._items.put_nowait(item)
        except queue.Full:
            self.dropped += 1

    def _produce(self) -> None:
        start = time.perf_counter()
        self.started.set()
        while self.sent < self.total:
            due = min(self.total, int((time.perf_counter() - start) * self.rate))
            while self.sent < due:
                data = self.frames[self.sent % len(self.frames)]
                if self.mode == "scapy":
                    pkt = Ether(data)  # disección completa, como en el hilo de AsyncSniffer
                    pkt.time = time.time()
                    self._put(pkt)
                else:
                    self._put(RawFrame(data, time.time()))
                self.sent += 1
            time.sleep(0.005)
        self.produce_seconds = time.perf_counter() - start
        self.done.set()

    def packets(self) -> Iterator[Packet | RawFrame | None]:
        threading.Thread(target=self._produce, name="bench-reader", daemon=True).start()
        while True:
            try:
                yield self._items.get(timeout=self.poll_interval)
                continue
            except queue.Empty:
                if self.done.is_set():
                    return
            yield None


class BenchPublisher(RedisStreamPublisher):
    """Publica en el stream de pruebas y no toca el estado del agente real."""

    def set_status(self, status: dict[str, Any]) -> None:
        """El estado del benchmark no se publica (el dashboard no debe verlo)."""


@dataclass
class Samples:
    cpu: list[float] = field(default_factory=list)
    rss_mb: list[float] = field(default_factory=list)
    queue_depth: list[int] = field(default_factory=list)


def sample(source: PacedLiveSource, stop: threading.Event, out: Samples) -> None:
    proc = psutil.Process()
    source.started.wait()
    proc.cpu_percent(None)
    while not stop.wait(1.0):
        out.cpu.append(proc.cpu_percent(None))  # % de UN núcleo (puede superar 100)
        out.rss_mb.append(proc.memory_info().rss / 2**20)
        out.queue_depth.append(source._items.qsize())
        if source.done.is_set():
            return


def run_agent(settings: Settings, rate: float, duration: float, mode: str) -> dict[str, Any]:
    frames = load_frames()
    client = redis.Redis.from_url(settings.redis_url)
    client.ping()
    client.delete(BENCH_STREAM)
    source = PacedLiveSource(frames, rate, duration, mode)
    publisher = BenchPublisher(client, stream=BENCH_STREAM, maxlen=int(rate * duration) + 10_000)
    agent = CaptureAgent(lambda: source, publisher, LOCAL, status_interval=3600)
    samples, stop = Samples(), threading.Event()
    sampler = threading.Thread(target=sample, args=(source, stop, samples), daemon=True)
    sampler.start()
    started = time.perf_counter()
    try:
        stats = agent.run()
        elapsed = time.perf_counter() - started
        stop.set()
        sampler.join()
        published = int(client.xlen(BENCH_STREAM))
    finally:
        client.delete(BENCH_STREAM)
        client.close()

    lost = source.sent - published
    cpu = samples.cpu
    return {
        "mode": mode,
        "rate_target_pps": rate,
        "duration_s": duration,
        "fixture_frames": len(frames),
        "sent": source.sent,
        "rate_achieved_pps": round(source.sent / source.produce_seconds, 1),
        "published": published,
        "dropped_queue": stats.dropped,
        "malformed": stats.malformed,
        "lost": lost,
        "loss_percent": round(100 * lost / source.sent, 3) if source.sent else 0.0,
        "drain_lag_s": round(elapsed - source.produce_seconds, 2),
        "cpu_mean_percent": round(statistics.fmean(cpu), 1) if cpu else None,
        "cpu_p95_percent": round(sorted(cpu)[int(0.95 * (len(cpu) - 1))], 1) if cpu else None,
        "cpu_max_percent": round(max(cpu), 1) if cpu else None,
        "rss_max_mb": round(max(samples.rss_mb), 1) if samples.rss_mb else None,
        "queue_depth_max": max(samples.queue_depth) if samples.queue_depth else 0,
        "cpu_samples": len(cpu),
    }


def run_worker(n_events: int) -> dict[str, Any]:
    """Capacidad de CPU del worker: eventos/s por flujos, estadísticas y detección (sin BD)."""
    frames = load_frames()
    events: list[PacketEvent] = []
    base = time.time()
    for i in range(n_events):
        frame = RawFrame(frames[i % len(frames)], base + i / 2000)  # tiempos a 2.000 pps
        events.append(parse_frame(frame, local=LOCAL, iface="bench0", scope="host_local"))
    pipeline = Pipeline(detector=build_engine(Settings(_env_file=None), iocs=IocSet([])))
    started = time.perf_counter()
    for i, event in enumerate(events, 1):
        pipeline.process(event)
        if i % 2000 == 0:  # el worker drena una vez por segundo de tráfico
            pipeline.drain(event.ts)
    pipeline.drain(force=True)
    elapsed = time.perf_counter() - started
    return {
        "events": n_events,
        "seconds": round(elapsed, 2),
        "events_per_second": round(n_events / elapsed),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--rate", type=float, default=2000.0, help="paquetes por segundo")
    parser.add_argument("--duration", type=float, default=60.0, help="segundos de carga")
    parser.add_argument("--worker-events", type=int, default=120_000)
    parser.add_argument(
        "--mode",
        choices=("raw", "scapy"),
        default="raw",
        help="raw: ruta actual (parser ligero); scapy: ruta anterior (disección completa)",
    )
    parser.add_argument("--json-out", type=Path, help="guarda el resultado en JSON")
    args = parser.parse_args(argv)

    agent = run_agent(get_settings(), args.rate, args.duration, args.mode)
    worker = run_worker(args.worker_events)
    verdict = {
        "cpu": agent["cpu_mean_percent"] is not None
        and agent["cpu_mean_percent"] <= TARGET["cpu_percent"],
        "rss": agent["rss_max_mb"] is not None and agent["rss_max_mb"] <= TARGET["rss_mb"],
        "loss": agent["loss_percent"] <= TARGET["loss_percent"],
    }
    result = {
        "machine": {
            "python": platform.python_version(),
            "os": platform.platform(),
            "cpu": platform.processor(),
            "logical_cpus": psutil.cpu_count(),
        },
        "target_d10": TARGET,
        "agent": agent,
        "worker_cpu_only": worker,
        "meets_d10": verdict,
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    text = json.dumps(result, indent=2, ensure_ascii=False)
    print(text)
    if args.json_out:
        args.json_out.write_text(text + "\n", encoding="utf-8")
    return 0 if all(verdict.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
