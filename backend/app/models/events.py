"""Esquema versionado del evento de paquete (bus `ns:events:v1`).

Un evento describe **solo metadatos** de un paquete: nunca se transporta ni se guarda el payload.
Cambiar un campo de forma incompatible exige subir `SCHEMA_VERSION` y el nombre del stream.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, fields
from typing import Any, Literal

SCHEMA_VERSION = 1

Direction = Literal["inbound", "outbound", "other"]
VisibilityScope = Literal["host_local", "span", "flow_export", "pcap_file"]


@dataclass(slots=True)
class PacketEvent:
    """Metadatos de un paquete capturado o leído de un pcap."""

    ts: float
    length: int
    protocol: str  # TCP, UDP, ICMP, ICMPv6, ARP, IGMP, OTHER
    direction: Direction = "other"
    iface: str | None = None
    scope: VisibilityScope = "host_local"
    src_mac: str | None = None
    dst_mac: str | None = None
    ip_version: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: str | None = None
    # Metadatos de aplicación visibles sin descifrar nada (D-01, reglas del proyecto).
    dns_query: str | None = None
    dns_qtype: int | None = None
    dns_rcode: int | None = None
    dns_response: bool | None = None
    dns_answers: list[str] = field(default_factory=list)
    sni: str | None = None
    http_host: str | None = None
    hostname: str | None = None  # nombre anunciado (DHCP, mDNS, NBNS)
    v: int = SCHEMA_VERSION

    def to_json(self) -> str:
        # Recorrido directo de los campos: `asdict()` copia en profundidad y es el paso más caro
        # de la ruta caliente del agente (D-10).
        data = {}
        for name in _FIELD_NAMES:
            value = getattr(self, name)
            if value is not None and value != []:
                data[name] = value
        return json.dumps(data, separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def from_json(cls, raw: str | bytes) -> PacketEvent:
        data: dict[str, Any] = json.loads(raw)
        version = data.get("v", SCHEMA_VERSION)
        if version != SCHEMA_VERSION:
            raise ValueError(f"Versión de esquema no soportada: {version}")
        known = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in data.items() if k in known})


_FIELD_NAMES = tuple(f.name for f in fields(PacketEvent))
