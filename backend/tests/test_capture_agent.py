import logging
import queue
import socket
import struct
import threading
import time
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import fakeredis
import pytest
from scapy.config import conf as scapy_conf
from scapy.layers.l2 import Ether
from scapy.packet import Packet

from app.capture import sources
from app.capture.agent import CaptureAgent
from app.capture.fastparse import RawFrame
from app.capture.parser import LocalIdentity
from app.capture.publishers import MemoryPublisher, RedisStreamPublisher
from app.capture.sources import (
    CaptureSource,
    CaptureUnavailableError,
    InterfaceError,
    LiveCaptureSource,
    PcapFileSource,
    translate_error,
)
from app.core.config import AGENT_STATUS_KEY, EVENTS_STREAM
from app.models.events import PacketEvent
from tests.conftest import FIXTURES, load_expected

LOCAL = LocalIdentity.of(["192.168.1.10"])


def _pcap_packets(name: str) -> list[Packet]:
    return [p for p in PcapFileSource(FIXTURES / f"{name}.pcap").packets() if p is not None]


class FlakySource(CaptureSource):
    """Entrega unos paquetes y luego falla como una interfaz que desaparece."""

    scope = "host_local"

    def __init__(self, packets: list[Packet], error: Exception | None) -> None:
        self.iface = "eth-test"
        self._packets = packets
        self._error = error
        self.closed = False

    def packets(self) -> Iterator[Packet | None]:
        yield from self._packets
        if self._error is not None:
            raise self._error

    def close(self) -> None:
        self.closed = True


def test_agent_publishes_every_pcap_packet_in_batches() -> None:
    publisher = MemoryPublisher()
    agent = CaptureAgent(
        lambda: PcapFileSource(FIXTURES / "port_scan.pcap"), publisher, LOCAL, batch_size=64
    )

    stats = agent.run()

    assert stats.packets == load_expected("port_scan")["total_packets"] == len(publisher.events)
    assert stats.bytes == load_expected("port_scan")["total_bytes"]
    assert publisher.batches == 4  # 200 paquetes en lotes de 64
    assert stats.state == "finished"


class DroppingSource(FlakySource):
    """Simula una cola en vivo que se llenó: la fuente informa de paquetes descartados."""

    def packets(self) -> Iterator[Packet | None]:
        self.dropped = 7
        yield from self._packets


def test_source_drops_are_reported_in_agent_status() -> None:
    publisher = MemoryPublisher()
    packets = _pcap_packets("basic_mix")[:10]
    agent = CaptureAgent(lambda: DroppingSource(packets, None), publisher, LOCAL)

    stats = agent.run()

    assert stats.packets == 10
    assert stats.dropped == 7
    assert publisher.statuses[-1]["dropped"] == 7


def test_live_source_counts_packets_dropped_when_queue_is_full() -> None:
    source = LiveCaptureSource("eth-test")
    source._queue = queue.Queue(maxsize=2)
    for pkt in _pcap_packets("basic_mix")[:5]:
        source._enqueue(RawFrame(bytes(pkt), float(pkt.time)))

    assert source.dropped == 3


def test_live_source_bounds_queued_bytes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "MAX_QUEUED_BYTES", 25_000)
    source = LiveCaptureSource("eth-test")
    for _ in range(4):
        source._enqueue(RawFrame(b"\x00" * 10_000, 1.0))  # tramas agrupadas grandes

    assert source.dropped == 2 and source._queue.qsize() == 2
    source._dequeue(0.1)
    source._enqueue(RawFrame(b"\x00" * 10_000, 1.0))  # al vaciarse, vuelve a haber sitio
    assert source.dropped == 2 and source._queued_bytes == 20_000


def test_interface_loss_is_logged_and_retried_without_crashing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    packets = _pcap_packets("basic_mix")
    sources = [
        FlakySource(packets[:5], InterfaceError("La interfaz eth-test ha desaparecido")),
        FlakySource([], OSError("Network is down")),
        FlakySource(packets[5:], None),
    ]
    created: list[FlakySource] = []

    def factory() -> CaptureSource:
        source = sources.pop(0)
        created.append(source)
        return source

    sleeps: list[float] = []
    publisher = MemoryPublisher()
    agent = CaptureAgent(factory, publisher, LOCAL, retry_delay=3.0, sleep=sleeps.append)

    stats = agent.run()

    assert stats.packets == len(packets) == len(publisher.events)
    assert stats.interface_errors == 2
    assert sleeps == [3.0, 3.0]
    assert all(s.closed for s in created)
    assert "ha desaparecido" in caplog.text
    assert any(s["state"] == "interface_down" for s in publisher.statuses)
    assert publisher.statuses[-1]["state"] == "finished"


def test_agent_gives_up_after_max_retries() -> None:
    agent = CaptureAgent(
        lambda: FlakySource([], InterfaceError("caída")),
        MemoryPublisher(),
        LOCAL,
        max_retries=2,
        sleep=lambda _: None,
    )

    with pytest.raises(InterfaceError):
        agent.run()
    assert agent.stats.interface_errors == 3


def test_missing_permissions_stops_with_clear_state() -> None:
    publisher = MemoryPublisher()
    agent = CaptureAgent(
        lambda: FlakySource([], CaptureUnavailableError("Permisos insuficientes")),
        publisher,
        LOCAL,
        sleep=lambda _: pytest.fail("no debe reintentar"),
    )

    with pytest.raises(CaptureUnavailableError):
        agent.run()
    assert publisher.statuses[-1]["state"] == "unavailable"
    assert "Permisos" in publisher.statuses[-1]["last_error"]


@pytest.mark.parametrize(
    ("exc", "kind", "text"),
    [
        (PermissionError("denied"), CaptureUnavailableError, "administrador"),
        (OSError("socket: Operation not permitted"), CaptureUnavailableError, "cap_net_raw"),
        (RuntimeError("winpcap is not installed"), CaptureUnavailableError, "Npcap"),
        (OSError("No such device exists"), InterfaceError, "eth9"),
    ],
)
def test_translate_error_gives_actionable_messages(
    exc: Exception, kind: type[Exception], text: str
) -> None:
    error = translate_error(exc, "eth9")

    assert isinstance(error, kind)
    assert text in str(error)


def test_redis_publisher_writes_stream_and_status() -> None:
    client = fakeredis.FakeRedis()
    publisher = RedisStreamPublisher(client, maxlen=1000)
    agent = CaptureAgent(lambda: PcapFileSource(FIXTURES / "basic_mix.pcap"), publisher, LOCAL)

    agent.run()

    entries: list[tuple[bytes, dict[bytes, bytes]]] = client.xrange(EVENTS_STREAM)  # type: ignore[assignment]
    assert len(entries) == load_expected("basic_mix")["total_packets"]
    first = PacketEvent.from_json(entries[0][1][b"e"])
    assert first.protocol == "ARP"
    assert client.get(AGENT_STATUS_KEY) is not None
    assert (client.ttl(AGENT_STATUS_KEY) or 0) > 0


class FakePcapSocket:
    """Imita `conf.L2listen(...)`: entrega tramas y luego lecturas vacías."""

    def __init__(self, frames: list[bytes], idle: float = 0.02, error: Exception | None = None):
        self.frames = list(frames)
        self.idle = idle
        self.error = error
        self.closed = False

    def recv_raw(self) -> tuple[Any, bytes | None, float | None]:
        if self.frames:
            return Ether, self.frames.pop(0), 1_700_000_000.0
        if self.error is not None:
            raise self.error
        if self.idle:
            time.sleep(self.idle)  # libpcap espera hasta el timeout si no hay tráfico
        return None, None, None

    def close(self) -> None:
        self.closed = True


def _live_source(monkeypatch: pytest.MonkeyPatch, sock: FakePcapSocket) -> LiveCaptureSource:
    monkeypatch.setattr(sources, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(scapy_conf, "L2listen", lambda **kw: sock, raising=False)
    return LiveCaptureSource("eth-test", poll_interval=0.05)


def test_live_source_feeds_raw_frames_through_the_fast_parser(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frames = [bytes(p) for p in _pcap_packets("basic_mix")[:20]]
    sock = FakePcapSocket(frames)
    publisher = MemoryPublisher()
    source = _live_source(monkeypatch, sock)
    agent = CaptureAgent(lambda: source, publisher, LOCAL)
    threading.Timer(0.5, agent.stop).start()

    stats = agent.run()

    assert stats.packets == 20 and stats.malformed == 0
    assert [e.length for e in publisher.events] == [len(f) for f in frames]
    assert all(e.iface == "eth-test" and e.scope == "host_local" for e in publisher.events)
    assert sock.closed and stats.state == "stopped"


def test_live_source_reports_a_vanished_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    sock = FakePcapSocket([], idle=0.0)  # vuelve vacío al instante: síntoma de error en pcap
    monkeypatch.setattr(sources, "INTERFACE_CHECK_SECONDS", 0.05)
    monkeypatch.setattr(sources, "interface_present", lambda name: False)
    source = _live_source(monkeypatch, sock)

    with pytest.raises(InterfaceError, match="ha desaparecido"):
        for _ in source.packets():
            pass
    source.close()


def test_live_source_keeps_running_while_the_interface_exists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sock = FakePcapSocket([], idle=0.0)
    monkeypatch.setattr(sources, "INTERFACE_CHECK_SECONDS", 0.05)
    monkeypatch.setattr(sources, "interface_present", lambda name: True)
    source = _live_source(monkeypatch, sock)
    started = time.monotonic()

    for item in source.packets():
        assert item is None
        if time.monotonic() - started > 0.4:
            break
    source.close()
    assert sock.closed


def test_live_source_translates_driver_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    sock = FakePcapSocket([], error=OSError("Network adapter is no longer available"))
    source = _live_source(monkeypatch, sock)

    with pytest.raises(InterfaceError, match="eth-test"):
        for _ in source.packets():
            pass
    source.close()


class LinuxStatsSocket(socket.socket):
    """Socket real cuyo PACKET_STATISTICS simula descartes (Linux los pone a cero al leerlos)."""

    drops_per_read = 3

    def getsockopt(self, level: int, option: int, *args: int) -> Any:
        if (level, option) == (sources.SOL_PACKET, sources.PACKET_STATISTICS):
            return struct.pack("II", 100, self.drops_per_read)
        return super().getsockopt(level, option, *args)


def test_kernel_drops_are_read_from_linux_packet_statistics() -> None:
    with LinuxStatsSocket(socket.AF_INET, socket.SOCK_DGRAM) as ins:
        sock = FakePcapSocket([])
        sock.ins = ins  # type: ignore[attr-defined]
        drops = sources.KernelDrops(sock)  # type: ignore[arg-type]
        assert [drops.read(), drops.read()] == [3, 3]


def test_kernel_drops_from_npcap_are_cumulative(monkeypatch: pytest.MonkeyPatch) -> None:
    totals = iter([5, 5, 12, None])
    monkeypatch.setattr(sources, "_pcap_drop_total", lambda pcap: next(totals))
    sock = FakePcapSocket([])
    sock.pcap_fd = SimpleNamespace(pcap=object())  # type: ignore[attr-defined]  # como Scapy
    drops = sources.KernelDrops(sock)  # type: ignore[arg-type]
    assert [drops.read() for _ in range(4)] == [5, 0, 7, 0]


def test_kernel_drops_ignore_sockets_without_statistics() -> None:
    assert sources.KernelDrops(FakePcapSocket([])).read() == 0  # type: ignore[arg-type]


def test_live_source_reports_kernel_drops_and_warns(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(sources, "DROP_STATS_SECONDS", 0.0)
    with LinuxStatsSocket(socket.AF_INET, socket.SOCK_DGRAM) as ins:
        sock = FakePcapSocket([bytes(p) for p in _pcap_packets("basic_mix")[:5]])
        sock.ins = ins  # type: ignore[attr-defined]
        source = _live_source(monkeypatch, sock)
        agent = CaptureAgent(lambda: source, MemoryPublisher(), LOCAL)
        threading.Timer(0.4, agent.stop).start()
        with caplog.at_level(logging.WARNING):
            stats = agent.run()

    assert source.kernel_dropped >= 3 and source.kernel_dropped % 3 == 0
    assert stats.dropped == source.dropped == source.kernel_dropped
    assert stats.packets == 5
    assert sum("descartó" in r.getMessage() for r in caplog.records) == 1  # un aviso por minuto


def test_capture_buffer_is_enlarged_on_real_sockets() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ins:
        sock = FakePcapSocket([])
        sock.ins = ins  # type: ignore[attr-defined]
        effective = sources.enlarge_buffer(sock)  # type: ignore[arg-type]
    assert effective is not None and effective >= 1024 * 1024
    assert sources.enlarge_buffer(FakePcapSocket([])) is None  # type: ignore[arg-type]


def test_small_capture_buffer_is_warned(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(sources, "enlarge_buffer", lambda sock: 212_992)
    source = _live_source(monkeypatch, FakePcapSocket([]))
    with caplog.at_level(logging.WARNING):
        iterator = source.packets()
        next(iterator)
    source.close()
    assert any("rmem_max" in r.getMessage() for r in caplog.records)


def test_npcap_socket_layout_matches_what_kernel_drops_reads() -> None:
    """Si Scapy cambia dónde guarda el manejador de pcap, los descartes de Npcap se perderían."""
    from scapy.arch import libpcap

    assert "pcap_fd" in libpcap._L2libpcapSocket.__slots__
