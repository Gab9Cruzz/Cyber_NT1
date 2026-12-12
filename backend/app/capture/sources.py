"""Fuentes de paquetes: interfaz en vivo (Npcap/libpcap) o archivo pcap (D-01).

Ambas implementan `CaptureSource.packets()`, un iterador que entrega paquetes y, en la fuente
en vivo, `None` periódicamente cuando no hay tráfico (para que el agente pueda vaciar lotes y
enviar su estado aunque la red esté en silencio).
"""

from __future__ import annotations

import logging
import os
import queue
import socket
import struct
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Iterator
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

# isort: off
from app.capture import scapy_compat  # noqa: F401 - antes de Scapy
from scapy.config import conf
from scapy.packet import Packet
from scapy.supersocket import SuperSocket
from scapy.utils import EDecimal, PcapReader, RawPcapReader
# isort: on

from app.capture.fastparse import RawFrame
from app.models.events import VisibilityScope

logger = logging.getLogger("netsentinel.capture")

NPCAP_URL = "https://npcap.com"


class CaptureError(Exception):
    """Error de captura con un mensaje pensado para el usuario."""


class CaptureUnavailableError(CaptureError):
    """No se puede capturar en este equipo (falta Npcap/libpcap o permisos). No se reintenta."""


class InterfaceError(CaptureError):
    """La interfaz no existe o ha desaparecido. El agente lo registra y reintenta."""


@dataclass(slots=True)
class InterfaceInfo:
    name: str
    description: str
    mac: str | None
    ips: list[str] = field(default_factory=list)
    is_default: bool = False


def _load_scapy_interfaces() -> None:
    # `conf.ifaces` solo se rellena al cargar el módulo de rutas de la plataforma.
    import scapy.all  # noqa: F401


def list_interfaces(*, include_virtual: bool = False) -> list[InterfaceInfo]:
    """Interfaces de red del equipo (no requiere privilegios).

    Por defecto omite las entradas sin IP (en Windows, filtros NDIS como "-QoS Packet
    Scheduler-0000", que no sirven para capturar).
    """
    _load_scapy_interfaces()
    default = conf.iface
    result: list[InterfaceInfo] = []
    for iface in conf.ifaces.values():
        ips: list[str] = []
        for addresses in getattr(iface, "ips", {}).values():
            ips.extend(str(a) for a in addresses)
        mac = str(iface.mac).lower() if getattr(iface, "mac", None) else None
        if not include_virtual and not ips:
            continue
        result.append(
            InterfaceInfo(
                name=str(iface.name),
                description=str(getattr(iface, "description", "") or ""),
                mac=mac,
                ips=ips,
                is_default=default is not None and iface.name == getattr(default, "name", None),
            )
        )
    result.sort(key=lambda i: (not i.is_default, i.name))
    return result


def find_interface(name: str | None) -> InterfaceInfo:
    """Busca una interfaz por nombre (o descripción); sin nombre, la interfaz por defecto."""
    interfaces = list_interfaces(include_virtual=True)
    if name is None:
        for info in interfaces:
            if info.is_default:
                return info
        raise InterfaceError("No hay interfaz por defecto: indica una con --interface.")
    for info in interfaces:
        if name in (info.name, info.description):
            return info
    names = ", ".join(i.name for i in list_interfaces()) or "ninguna"
    raise InterfaceError(f"La interfaz {name!r} no existe. Disponibles: {names}.")


def ensure_capture_available() -> None:
    """Comprueba que hay un proveedor de captura; si no, explica cómo resolverlo."""
    _load_scapy_interfaces()
    if os.name == "nt" and not conf.use_pcap:
        raise CaptureUnavailableError(
            "Npcap no está instalado o no se ha podido cargar. Instálalo desde "
            f"{NPCAP_URL} marcando 'Restrict Npcap driver's access to Administrators only' "
            "y ejecuta el agente como administrador (D-05). "
            "Sin Npcap puedes analizar archivos con --pcap."
        )


def translate_error(exc: BaseException, iface: str | None) -> CaptureError:
    """Convierte errores de Scapy/Npcap/libpcap en errores con un mensaje claro."""
    text = str(exc)
    lowered = text.lower()
    if isinstance(exc, PermissionError) or any(
        marker in lowered
        for marker in ("operation not permitted", "permission denied", "access is denied")
    ):
        return CaptureUnavailableError(
            "Permisos insuficientes para capturar. En Windows ejecuta el agente como "
            "administrador (Npcap restringido a administradores, D-05); en Linux concede "
            "cap_net_raw,cap_net_admin al intérprete del venv del agente. "
            f"Detalle: {text}"
        )
    if "winpcap is not installed" in lowered or "no libpcap provider" in lowered:
        return CaptureUnavailableError(f"Falta Npcap/libpcap ({NPCAP_URL}). Detalle: {text}")
    return InterfaceError(f"Error en la interfaz {iface or '(por defecto)'}: {text}")


class CaptureSource(ABC):
    scope: VisibilityScope
    iface: str | None
    # Paquetes descartados antes de llegar al parser (cola llena en vivo); 0 en pcap.
    dropped: int = 0

    @abstractmethod
    def packets(self) -> Iterator[Packet | RawFrame | None]:
        """Itera paquetes (Scapy) o tramas sin diseccionar; `None` = "sin tráfico por ahora"."""

    def close(self) -> None:  # noqa: B027 - por defecto no hay nada que liberar
        """Libera recursos de la fuente."""


class PcapFileSource(CaptureSource):
    """Lee un archivo pcap o pcapng (usado por las pruebas y para importar capturas)."""

    scope: VisibilityScope = "pcap_file"

    def __init__(self, path: Path) -> None:
        if not path.is_file():
            raise CaptureError(f"No existe el archivo pcap: {path}")
        self.path = path
        self.iface = None

    def packets(self) -> Iterator[Packet | None]:
        with PcapReader(str(self.path)) as reader:
            yield from reader

    def frames(self) -> Iterator[RawFrame]:
        """Tramas sin diseccionar (pcap o pcapng), con la misma marca de tiempo que Scapy.

        Para importar capturas grandes con el parser ligero: diseccionar con Scapy cada paquete
        es unas 20 veces más lento (docs/PERFORMANCE.md).
        """
        with RawPcapReader(str(self.path)) as reader:
            nano = bool(getattr(reader, "nano", False))
            fixed_link = getattr(reader, "linktype", None)
            for data, meta in reader:
                info: Any = meta  # pcap: sec/usec; pcapng: linktype/tsresol/tshigh/tslow
                linktype = getattr(info, "linktype", fixed_link)
                if hasattr(info, "tsresol"):
                    ts = EDecimal((info.tshigh << 32) + info.tslow) / info.tsresol
                else:
                    ts = EDecimal(info.sec + Decimal(10) ** (-9 if nano else -6) * info.usec)
                link = conf.l2types.num2layer.get(linktype, conf.raw_layer) if linktype else None
                yield RawFrame(data, float(ts), info.wirelen, link or conf.raw_layer)


# Buffer del socket de captura. Scapy usa 64 KB; con tráfico real (tarjetas que agrupan segmentos
# TCP en tramas de ~15 KB) el kernel descartaba ~11 % de las tramas durante una descarga (D-28).
CAPTURE_BUFFER_BYTES = 8 * 1024 * 1024
# Tope de memoria de la cola (D-10: ≤ 150 MB): con tramas agrupadas de hasta 64 KB, 50.000
# tramas serían ~3 GB.
MAX_QUEUED_BYTES = 32 * 1024 * 1024
# El hilo lector suelta el GIL en cada lectura del socket y, si el consumidor está ocupado, tarda
# hasta el intervalo de cambio de hilo (5 ms por defecto) en recuperarlo: bajo una ráfaga leía
# ~200 tramas/s y el kernel descartaba el 18-25 % al arrancar cada descarga real. Con 0,5 ms,
# entre 0,6 % y 4,5 % en el mismo equipo (D-28). Solo se aplica en el proceso del agente.
CAPTURE_SWITCH_INTERVAL = 0.0005
DROP_STATS_SECONDS = 1.0
DROP_WARNING_SECONDS = 60.0
SOL_PACKET = 263
PACKET_STATISTICS = 6


def enlarge_buffer(sock: SuperSocket) -> int | None:
    """Linux (AF_PACKET): amplía el buffer de recepción y devuelve el tamaño efectivo.

    El kernel lo limita a `net.core.rmem_max`. Con Npcap el buffer lo fija el driver (1 MB por
    defecto) y Scapy no permite cambiarlo: devuelve None.
    """
    ins = getattr(sock, "ins", None)
    if not isinstance(ins, socket.socket):
        return None
    try:
        ins.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, CAPTURE_BUFFER_BYTES)
        return int(ins.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF))
    except OSError:
        logger.debug("No se pudo ampliar el buffer de captura", exc_info=True)
        return None


def _pcap_drop_total(pcap: Any) -> int | None:
    """Descartes acumulados según libpcap/Npcap (`pcap_stats`)."""
    import ctypes

    from scapy.libs.winpcapy import pcap_stat, pcap_stats

    stat = pcap_stat()
    if pcap_stats(pcap, ctypes.byref(stat)) != 0:
        return None
    return int(stat.ps_drop) + int(stat.ps_ifdrop)


class KernelDrops:
    """Tramas que el kernel o el driver descartaron antes de que el agente pudiera leerlas.

    Scapy no las comunica; sin esto, la pérdida bajo carga sería invisible.
    """

    def __init__(self, sock: SuperSocket) -> None:
        self.sock = sock
        self._pcap_last = 0

    def read(self) -> int:
        """Descartes nuevos desde la última lectura."""
        ins = getattr(self.sock, "ins", None)
        try:
            if isinstance(ins, socket.socket):
                # Linux: PACKET_STATISTICS devuelve (recibidas, descartadas) y las pone a cero.
                _, drops = struct.unpack("II", ins.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
                return int(drops)
            # libpcap/Npcap: Scapy guarda el manejador en `pcap_fd` (_PcapWrapper_libpcap.pcap).
            pcap = getattr(getattr(self.sock, "pcap_fd", None), "pcap", None)
            if pcap is not None:
                total = _pcap_drop_total(pcap)
                if total is not None:
                    new, self._pcap_last = max(total - self._pcap_last, 0), total
                    return new
        except Exception:
            logger.debug("No se pudieron leer las estadísticas de captura", exc_info=True)
        return 0


FAST_EMPTY_SECONDS = 0.005  # una lectura vacía más rápida que esto no esperó al timeout
FAST_EMPTY_BACKOFF = 0.01
INTERFACE_CHECK_SECONDS = 5.0


def interface_present(name: str) -> bool:
    """¿Sigue existiendo la interfaz? Ante cualquier duda responde que sí (no corta la captura)."""
    try:
        conf.ifaces.reload()
        return any(
            name in (str(i.name), str(getattr(i, "description", ""))) for i in conf.ifaces.values()
        )
    except Exception:
        logger.debug("No se pudo recargar la lista de interfaces", exc_info=True)
        return True


class LiveCaptureSource(CaptureSource):
    """Captura en vivo con un socket de libpcap/Npcap leyendo tramas sin diseccionar.

    Un hilo lector entrega `RawFrame` (bytes + marca de tiempo) a una cola acotada; el agente
    las interpreta con el parser ligero (`fastparse`), que solo recurre a Scapy en casos raros.
    Diseccionar cada paquete con Scapy (como hace `AsyncSniffer`) no cumple D-10.
    `dropped` suma las tramas descartadas por cola llena y las que descartó el kernel o el driver.
    """

    scope: VisibilityScope = "host_local"

    def __init__(self, iface: str, bpf: str = "", poll_interval: float = 0.5) -> None:
        self.iface = iface
        self.bpf = bpf
        self.poll_interval = poll_interval
        self._queue: queue.Queue[RawFrame] = queue.Queue(maxsize=50_000)
        self._socket: SuperSocket | None = None
        self._reader: threading.Thread | None = None
        self._closing = threading.Event()
        self._error: BaseException | None = None
        self.dropped = 0
        self.kernel_dropped = 0
        self._drop_warned_at = 0.0
        self._queued_bytes = 0
        self._bytes_lock = threading.Lock()

    def _count_kernel_drops(self, drops: KernelDrops) -> None:
        new = drops.read()
        if not new:
            return
        self.kernel_dropped += new
        self.dropped += new
        now = time.monotonic()
        if now - self._drop_warned_at >= DROP_WARNING_SECONDS:
            self._drop_warned_at = now
            logger.warning(
                "El sistema descartó %d tramas en %s antes de leerlas (total %d): la captura "
                "no da abasto. En Linux, sube net.core.rmem_max; reduce el tráfico con --bpf.",
                new,
                self.iface,
                self.kernel_dropped,
            )

    def _enqueue(self, frame: RawFrame) -> None:
        size = len(frame.data)
        with self._bytes_lock:
            if self._queued_bytes + size > MAX_QUEUED_BYTES:
                self.dropped += 1
                return
            self._queued_bytes += size
        try:
            self._queue.put_nowait(frame)
        except queue.Full:
            with self._bytes_lock:
                self._queued_bytes -= size
            self.dropped += 1

    def _dequeue(self, timeout: float) -> RawFrame:
        frame = self._queue.get(timeout=timeout)
        with self._bytes_lock:
            self._queued_bytes -= len(frame.data)
        return frame

    def _read_loop(self, sock: SuperSocket) -> None:
        # libpcap espera hasta ~100 ms por paquete. Si un error de la interfaz (p. ej. adaptador
        # desconectado) hace que vuelva vacío al instante, Scapy no lo comunica: se evita girar
        # en vacío y, si dura, se comprueba si la interfaz sigue existiendo.
        anomaly_since: float | None = None
        drops = KernelDrops(sock)
        stats_at = time.monotonic()
        try:
            while not self._closing.is_set():
                started = time.monotonic()
                if started - stats_at >= DROP_STATS_SECONDS:
                    stats_at = started
                    self._count_kernel_drops(drops)
                link, data, ts = sock.recv_raw()
                if data is not None and link is not None:
                    anomaly_since = None
                    self._enqueue(RawFrame(data, float(ts or time.time()), None, link))
                    continue
                now = time.monotonic()
                if now - started >= FAST_EMPTY_SECONDS:
                    anomaly_since = None  # espera normal sin tráfico
                    continue
                anomaly_since = anomaly_since if anomaly_since is not None else now
                if now - anomaly_since >= INTERFACE_CHECK_SECONDS:
                    if self.iface and not interface_present(self.iface):
                        raise InterfaceError(f"La interfaz {self.iface} ha desaparecido.")
                    anomaly_since = now
                time.sleep(FAST_EMPTY_BACKOFF)
        except Exception as exc:  # la interfaz desapareció o el driver falló
            if not self._closing.is_set():
                self._error = exc

    def packets(self) -> Iterator[Packet | RawFrame | None]:
        ensure_capture_available()
        try:
            sock = conf.L2listen(iface=self.iface, filter=self.bpf or None)
        except Exception as exc:
            raise translate_error(exc, self.iface) from exc
        self._socket = sock
        effective = enlarge_buffer(sock)
        if effective is not None and effective < CAPTURE_BUFFER_BYTES:
            logger.warning(
                "Buffer de captura limitado a %d KB por el sistema (se pidieron %d KB): con "
                "mucho tráfico puede haber pérdidas. Súbelo con `sysctl -w net.core.rmem_max=%d`.",
                effective // 1024,
                CAPTURE_BUFFER_BYTES // 1024,
                CAPTURE_BUFFER_BYTES,
            )
        self._closing.clear()
        self._reader = threading.Thread(
            target=self._read_loop, args=(sock,), name="capture-reader", daemon=True
        )
        self._reader.start()
        while True:
            try:
                yield self._dequeue(self.poll_interval)
                continue
            except queue.Empty:
                pass
            reader = self._reader
            if reader is None:
                return
            if not reader.is_alive():
                error = self._error
                if error is not None:
                    raise translate_error(error, self.iface) from error
                raise InterfaceError(f"La captura en {self.iface} se detuvo de forma inesperada.")
            yield None

    def close(self) -> None:
        self._closing.set()
        reader, self._reader = self._reader, None
        if reader is not None:
            reader.join(timeout=2.0)
        sock, self._socket = self._socket, None
        if sock is not None:
            try:
                sock.close()
            except Exception:  # la interfaz puede haber desaparecido ya
                logger.debug("Error al cerrar el socket de captura", exc_info=True)
