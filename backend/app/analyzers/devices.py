"""Inventario de dispositivos de la red local (IP, MAC, fabricante y nombre visible).

Con alcance `host_local` (D-04) el inventario es parcial: se ve este equipo, la puerta de
enlace y los dispositivos que hablan con él o anuncian algo por broadcast/multicast (ARP, DHCP,
mDNS). Las IP públicas nunca se asignan a un dispositivo: detrás de la MAC de la puerta de
enlace hay todo Internet.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from app.analyzers.classify import is_lan_host_address
from app.analyzers.oui import vendor_for
from app.models.events import PacketEvent

_IGNORED_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}


def is_unicast_mac(mac: str | None) -> bool:
    if not mac or mac in _IGNORED_MACS:
        return False
    try:
        return not int(mac[:2], 16) & 0x01  # bit I/G: multicast
    except ValueError:
        return False


@dataclass(slots=True)
class DeviceState:
    mac: str
    first_seen: float
    last_seen: float
    ips: set[str] = field(default_factory=set)
    hostname: str | None = None
    vendor: str | None = None
    is_local_host: bool = False
    # Contadores incrementales desde el último drain (se suman a los de la base de datos).
    packets_sent: int = 0
    bytes_sent: int = 0
    packets_received: int = 0
    bytes_received: int = 0
    dirty: bool = True


class DeviceInventory:
    def __init__(self) -> None:
        self.devices: dict[str, DeviceState] = {}
        self.new_devices: list[str] = []  # MACs vistas por primera vez desde el último drain

    def _touch(self, mac: str, ts: float) -> DeviceState:
        device = self.devices.get(mac)
        if device is None:
            device = DeviceState(mac=mac, first_seen=ts, last_seen=ts, vendor=vendor_for(mac))
            self.devices[mac] = device
            self.new_devices.append(mac)
        device.last_seen = max(device.last_seen, ts)
        device.first_seen = min(device.first_seen, ts)
        device.dirty = True
        return device

    def observe(self, event: PacketEvent) -> None:
        src_mac, dst_mac = event.src_mac, event.dst_mac
        if src_mac is not None and is_unicast_mac(src_mac):
            src = self._touch(src_mac, event.ts)
            src.packets_sent += 1
            src.bytes_sent += event.length
            if event.src_ip is not None and is_lan_host_address(event.src_ip):
                src.ips.add(event.src_ip)
            if event.direction == "outbound":
                src.is_local_host = True
            if event.hostname:
                src.hostname = event.hostname
        if dst_mac is not None and is_unicast_mac(dst_mac):
            dst = self._touch(dst_mac, event.ts)
            dst.packets_received += 1
            dst.bytes_received += event.length
            # La IP destino solo identifica al equipo si es de la LAN y no es una respuesta ARP
            # dirigida a otro (en ARP, dst_ip es la IP buscada, no la del dueño de dst_mac).
            if (
                event.protocol != "ARP"
                and event.dst_ip is not None
                and is_lan_host_address(event.dst_ip)
            ):
                dst.ips.add(event.dst_ip)
            if event.direction == "inbound":
                dst.is_local_host = True

    def lan_device_for_ip(self, ip: str | None) -> str | None:
        """MAC del dispositivo de la LAN que tiene esa IP, si se conoce."""
        if ip is None or not is_lan_host_address(ip):
            return None
        for device in self.devices.values():
            if ip in device.ips:
                return device.mac
        return None

    def drain(self) -> tuple[list[DeviceState], list[str]]:
        """Copia de los dispositivos modificados (con sus incrementos) y MACs nuevas.

        Tras la llamada, los contadores incrementales vuelven a cero.
        """
        changed: list[DeviceState] = []
        for device in self.devices.values():
            if not device.dirty:
                continue
            changed.append(replace(device, ips=set(device.ips)))
            device.dirty = False
            device.packets_sent = device.bytes_sent = 0
            device.packets_received = device.bytes_received = 0
        new, self.new_devices = self.new_devices, []
        return changed, new
