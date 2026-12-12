"""Agregación de paquetes en flujos bidireccionales.

Un flujo se identifica por protocolo y los dos extremos (IP, puerto), sin importar el sentido.
El "origen" es quien envió el primer paquete (o el cliente, si el primero visto es un SYN-ACK).
Un flujo se cierra por: FIN en ambos sentidos o RST (TCP), inactividad, o duración máxima
(los flujos muy largos se cortan y continúan en un flujo nuevo, para persistir datos a tiempo).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.analyzers.classify import TrafficScope, traffic_scope
from app.analyzers.services import service_name
from app.models.events import Direction, PacketEvent

FlowKey = tuple[str, str, int, str, int]

IDLE_TIMEOUT = {"TCP": 120.0, "UDP": 60.0}
DEFAULT_IDLE_TIMEOUT = 30.0
TCP_CLOSED_GRACE = 5.0
ACTIVE_TIMEOUT = 300.0


@dataclass(slots=True)
class Flow:
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    first_seen: float
    last_seen: float
    src_mac: str | None = None
    dst_mac: str | None = None
    service: str = ""
    domain: str | None = None
    scope: TrafficScope = "local"
    direction: Direction = "other"
    iface: str | None = None
    capture_scope: str = "host_local"
    packets_out: int = 0  # origen -> destino
    bytes_out: int = 0
    packets_in: int = 0  # destino -> origen
    bytes_in: int = 0
    tcp_flags: set[str] = field(default_factory=set)
    fin_src: bool = False
    fin_dst: bool = False
    reset: bool = False

    @property
    def packets(self) -> int:
        return self.packets_out + self.packets_in

    @property
    def bytes(self) -> int:
        return self.bytes_out + self.bytes_in

    @property
    def duration(self) -> float:
        return self.last_seen - self.first_seen

    @property
    def tcp_closed(self) -> bool:
        return self.reset or (self.fin_src and self.fin_dst)


def flow_key(event: PacketEvent) -> FlowKey | None:
    if event.src_ip is None or event.dst_ip is None:
        return None
    a = (event.src_ip, event.src_port or 0)
    b = (event.dst_ip, event.dst_port or 0)
    lo, hi = (a, b) if a <= b else (b, a)
    return (event.protocol, lo[0], lo[1], hi[0], hi[1])


class DnsCache:
    """Última consulta DNS que resolvió a cada IP: da nombre a los flujos sin SNI."""

    def __init__(self, max_entries: int = 50_000) -> None:
        self.max_entries = max_entries
        self._names: dict[str, str] = {}

    def observe(self, event: PacketEvent) -> None:
        if event.dns_response and event.dns_query and event.dns_rcode in (0, None):
            for ip in event.dns_answers:
                if len(self._names) >= self.max_entries:
                    self._names.pop(next(iter(self._names)))
                self._names[ip] = event.dns_query

    def name_for(self, ip: str) -> str | None:
        return self._names.get(ip)


class FlowTable:
    def __init__(self, dns: DnsCache | None = None) -> None:
        self.flows: dict[FlowKey, Flow] = {}
        self.dns = dns or DnsCache()

    def __len__(self) -> int:
        return len(self.flows)

    def _new_flow(self, event: PacketEvent) -> Flow:
        if event.src_ip is None or event.dst_ip is None:
            raise ValueError("Un flujo necesita IP de origen y destino")
        reverse = event.protocol == "TCP" and event.tcp_flags == "SA"
        if reverse:
            src = (event.dst_ip, event.dst_port or 0, event.dst_mac)
            dst = (event.src_ip, event.src_port or 0, event.src_mac)
        else:
            src = (event.src_ip, event.src_port or 0, event.src_mac)
            dst = (event.dst_ip, event.dst_port or 0, event.dst_mac)
        direction: Direction = event.direction
        if reverse and direction != "other":
            direction = "inbound" if direction == "outbound" else "outbound"
        return Flow(
            protocol=event.protocol,
            src_ip=src[0],
            src_port=src[1],
            src_mac=src[2],
            dst_ip=dst[0],
            dst_port=dst[1],
            dst_mac=dst[2],
            first_seen=event.ts,
            last_seen=event.ts,
            service=service_name(event.protocol, src[1] or None, dst[1] or None),
            domain=self.dns.name_for(dst[0]),
            scope=traffic_scope(src[0], dst[0]),
            direction=direction,
            iface=event.iface,
            capture_scope=event.scope,
        )

    def update(self, event: PacketEvent) -> tuple[Flow | None, list[Flow]]:
        """Añade el paquete a su flujo. Devuelve el flujo y los que se han cerrado por él."""
        self.dns.observe(event)
        key = flow_key(event)
        if key is None:
            return None, []
        closed: list[Flow] = []
        flow = self.flows.get(key)
        if flow is not None and (
            event.ts - flow.first_seen > ACTIVE_TIMEOUT
            or (flow.tcp_closed and event.tcp_flags is not None and "S" in event.tcp_flags)
        ):
            closed.append(self.flows.pop(key))  # corte por duración o reutilización del puerto
            flow = None
        if flow is None:
            flow = self._new_flow(event)
            self.flows[key] = flow

        forward = event.src_ip == flow.src_ip and (event.src_port or 0) == flow.src_port
        if forward:
            flow.packets_out += 1
            flow.bytes_out += event.length
        else:
            flow.packets_in += 1
            flow.bytes_in += event.length
        flow.last_seen = max(flow.last_seen, event.ts)
        if event.sni:
            flow.domain = event.sni
        elif event.http_host and not flow.domain:
            flow.domain = event.http_host
        elif event.dns_query and not flow.domain:
            flow.domain = event.dns_query

        if event.tcp_flags is not None:
            flags = event.tcp_flags
            flow.tcp_flags.update(flags)
            if "R" in flags:
                flow.reset = True
            if "F" in flags:
                if forward:
                    flow.fin_src = True
                else:
                    flow.fin_dst = True
        return flow, closed

    def expire(self, now: float, force: bool = False) -> list[Flow]:
        """Cierra los flujos inactivos (o todos con `force`)."""
        expired: list[Flow] = []
        for key, flow in list(self.flows.items()):
            idle = now - flow.last_seen
            limit = (
                TCP_CLOSED_GRACE
                if flow.tcp_closed
                else IDLE_TIMEOUT.get(flow.protocol, DEFAULT_IDLE_TIMEOUT)
            )
            if force or idle > limit or now - flow.first_seen > ACTIVE_TIMEOUT:
                expired.append(self.flows.pop(key))
        return expired
