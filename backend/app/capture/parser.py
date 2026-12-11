"""Conversión de un paquete de Scapy en un `PacketEvent` con solo metadatos.

El payload se inspecciona en memoria únicamente para leer metadatos visibles sin descifrar
(SNI del ClientHello de TLS, cabecera Host de HTTP, nombres DNS/DHCP) y nunca se copia al evento.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# isort: off
from app.capture import scapy_compat  # noqa: F401 - silencia avisos de Scapy antes de importarlo
from scapy.layers.dhcp import DHCP
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
# isort: on

from app.models.events import PacketEvent, VisibilityScope

_IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
_IPV6_EXT_HEADERS = {0, 43, 44, 50, 51, 60, 135}
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"PATCH ", b"OPTIONS ")
_MAX_NAME = 253


@dataclass(frozen=True, slots=True)
class LocalIdentity:
    """Direcciones que pertenecen a "este equipo": definen si un paquete entra o sale."""

    ips: frozenset[str] = field(default_factory=frozenset)
    macs: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def of(cls, ips: list[str] | None = None, macs: list[str] | None = None) -> LocalIdentity:
        return cls(
            ips=frozenset(ips or []),
            macs=frozenset(m.lower() for m in (macs or [])),
        )


def _clean_name(raw: bytes | str | None) -> str | None:
    if raw is None:
        return None
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    text = text.strip().rstrip(".").lower()
    if not text or len(text) > _MAX_NAME or not text.isprintable():
        return None
    return text


def extract_sni(data: bytes) -> str | None:
    """Devuelve el server_name de un ClientHello de TLS, o None si no lo es o está truncado."""
    # Registro TLS: tipo 0x16 (handshake) + versión(2) + longitud(2); handshake tipo 1.
    if len(data) < 6 or data[0] != 0x16 or data[5] != 0x01:
        return None
    try:
        pos = 5 + 4 + 2 + 32  # cabecera de registro, de handshake, versión y random
        pos += 1 + data[pos]  # session_id
        pos += 2 + int.from_bytes(data[pos : pos + 2], "big")  # cipher_suites
        pos += 1 + data[pos]  # compression_methods
        end = min(len(data), pos + 2 + int.from_bytes(data[pos : pos + 2], "big"))
        pos += 2
        while pos + 4 <= end:
            ext_type = int.from_bytes(data[pos : pos + 2], "big")
            ext_len = int.from_bytes(data[pos + 2 : pos + 4], "big")
            pos += 4
            if ext_type == 0:  # server_name
                if pos + 5 > end or data[pos + 2] != 0:
                    return None
                name_len = int.from_bytes(data[pos + 3 : pos + 5], "big")
                name = data[pos + 5 : pos + 5 + name_len]
                return _clean_name(name) if len(name) == name_len else None
            pos += ext_len
    except IndexError:
        return None
    return None


def extract_http_host(data: bytes) -> str | None:
    """Devuelve la cabecera Host de una petición HTTP/1.x en claro."""
    if not data.startswith(_HTTP_METHODS):
        return None
    head = data[:4096]
    marker = head.lower().find(b"\r\nhost:")
    if marker < 0:
        return None
    start = marker + len(b"\r\nhost:")
    end = head.find(b"\r\n", start)
    value = head[start : end if end >= 0 else len(head)]
    host = _clean_name(value)
    if host and ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0]
    return host


def _dns_fields(event: PacketEvent, dns: DNS, sport: int | None) -> None:
    questions = dns.qd if isinstance(dns.qd, list) else ([dns.qd] if dns.qd else [])
    if questions:
        event.dns_query = _clean_name(questions[0].qname)
        event.dns_qtype = int(questions[0].qtype)
    event.dns_response = bool(dns.qr)
    if dns.qr:
        event.dns_rcode = int(dns.rcode)
    answers = dns.an if isinstance(dns.an, list) else ([dns.an] if dns.an else [])
    for rr in answers[:16]:
        rtype = getattr(rr, "type", None)
        if rtype in (1, 28):  # A, AAAA
            event.dns_answers.append(str(rr.rdata))
            name = _clean_name(getattr(rr, "rrname", None))
            # mDNS: un equipo anuncia su propio nombre "<host>.local".
            if sport == 5353 and name and name.endswith(".local") and not event.hostname:
                event.hostname = name.removesuffix(".local")


def _dhcp_hostname(dhcp: DHCP) -> str | None:
    for option in dhcp.options:
        if isinstance(option, tuple) and option[0] == "hostname" and len(option) > 1:
            return _clean_name(option[1])
    return None


def _direction(event: PacketEvent, local: LocalIdentity) -> None:
    if event.src_ip in local.ips or (event.src_mac and event.src_mac in local.macs):
        event.direction = "outbound"
    elif event.dst_ip in local.ips or (event.dst_mac and event.dst_mac in local.macs):
        event.direction = "inbound"
    else:
        event.direction = "other"


def _ipv6_protocol(ip6: IPv6) -> int:
    """Número de protocolo de transporte saltando cabeceras de extensión."""
    nh = int(ip6.nh)
    layer: Packet = ip6.payload
    while nh in _IPV6_EXT_HEADERS and hasattr(layer, "nh"):
        nh = int(layer.nh)
        layer = layer.payload
    return nh


def parse_packet(
    pkt: Packet,
    *,
    local: LocalIdentity,
    iface: str | None = None,
    scope: VisibilityScope = "host_local",
) -> PacketEvent:
    """Extrae los metadatos de `pkt`. No lanza excepciones por paquetes truncados raros."""
    wirelen = getattr(pkt, "wirelen", None)
    # Sin wirelen, la longitud es la de los bytes recibidos: `len(pkt)` reconstruye el paquete
    # y algunas capas (p. ej. IGMP) cambian de tamaño al reconstruirse.
    original = getattr(pkt, "original", None)
    event = PacketEvent(
        ts=float(pkt.time),
        length=int(wirelen) if wirelen else (len(original) if original else len(pkt)),
        protocol="OTHER",
        iface=iface,
        scope=scope,
    )
    if Ether in pkt:
        event.src_mac = str(pkt[Ether].src).lower()
        event.dst_mac = str(pkt[Ether].dst).lower()

    if ARP in pkt:
        arp = pkt[ARP]
        event.protocol = "ARP"
        event.src_ip, event.dst_ip = str(arp.psrc), str(arp.pdst)
        event.src_mac = str(arp.hwsrc).lower()
    elif IP in pkt:
        ip = pkt[IP]
        event.ip_version = 4
        event.src_ip, event.dst_ip = str(ip.src), str(ip.dst)
        event.protocol = _IP_PROTOCOLS.get(int(ip.proto), "OTHER")
    elif IPv6 in pkt:
        ip6 = pkt[IPv6]
        event.ip_version = 6
        event.src_ip, event.dst_ip = str(ip6.src), str(ip6.dst)
        event.protocol = _IP_PROTOCOLS.get(_ipv6_protocol(ip6), "OTHER")

    sport: int | None = None
    if event.protocol == "TCP" and TCP in pkt:
        tcp = pkt[TCP]
        sport, event.dst_port = int(tcp.sport), int(tcp.dport)
        event.tcp_flags = str(tcp.flags)
        if Raw in tcp:
            data = bytes(tcp[Raw].load)
            event.sni = extract_sni(data)
            if event.sni is None:
                event.http_host = extract_http_host(data)
    elif event.protocol == "UDP" and UDP in pkt:
        udp = pkt[UDP]
        sport, event.dst_port = int(udp.sport), int(udp.dport)
        if DHCP in pkt:
            event.hostname = _dhcp_hostname(pkt[DHCP])
    elif event.protocol == "ICMP" and ICMP not in pkt:
        event.protocol = "OTHER"
    event.src_port = sport

    if DNS in pkt and event.protocol in ("UDP", "TCP"):
        _dns_fields(event, pkt[DNS], sport)

    _direction(event, local)
    return event
