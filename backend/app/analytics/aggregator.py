"""Acumulación de contadores de tráfico por minuto y dimensiones (Fase 4).

Cada paquete suma a una celda (minuto, dispositivo, IP, protocolo, servicio, dirección, alcance).
Las celdas se vuelcan a `traffic_stats` con granularidad `minute`; los resúmenes por hora y día
se calculan en la base de datos (rollups, Fase 8).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from app.analyzers.classify import is_lan_host_address, traffic_scope
from app.analyzers.devices import is_unicast_mac
from app.analyzers.flows import Flow
from app.analyzers.services import service_name
from app.models.events import PacketEvent

MINUTE = 60


@dataclass(frozen=True, slots=True)
class StatKey:
    bucket: int  # inicio del minuto (epoch, segundos)
    device_mac: str
    ip: str
    protocol: str
    service: str
    direction: str
    traffic_scope: str


@dataclass(slots=True)
class StatRow:
    key: StatKey
    packets: int
    bytes: int


def local_endpoint(event: PacketEvent) -> tuple[str, str]:
    """MAC e IP del lado "de la LAN" del paquete (el dispositivo al que se atribuye)."""
    if event.direction == "inbound":
        mac, ip = event.dst_mac, event.dst_ip
    else:
        mac, ip = event.src_mac, event.src_ip
    return (
        mac if is_unicast_mac(mac) and mac else "",
        ip if is_lan_host_address(ip) and ip else "",
    )


class TrafficAggregator:
    def __init__(self) -> None:
        self._cells: dict[StatKey, list[int]] = defaultdict(lambda: [0, 0])

    def add(self, event: PacketEvent, flow: Flow | None) -> None:
        mac, ip = local_endpoint(event)
        if flow is not None:
            service, scope = flow.service, flow.scope
        else:
            service = service_name(event.protocol, event.src_port, event.dst_port)
            scope = traffic_scope(event.src_ip, event.dst_ip)
        key = StatKey(
            bucket=int(event.ts // MINUTE) * MINUTE,
            device_mac=mac,
            ip=ip,
            protocol=event.protocol,
            service=service,
            direction=event.direction,
            traffic_scope=scope,
        )
        cell = self._cells[key]
        cell[0] += 1
        cell[1] += event.length

    def drain(self) -> list[StatRow]:
        rows = [StatRow(key, packets, size) for key, (packets, size) in self._cells.items()]
        self._cells.clear()
        return rows
