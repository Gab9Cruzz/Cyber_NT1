"""Parser ligero de tramas Ethernet en bytes (ruta caliente de la captura en vivo, D-01/D-10).

Diseccionar cada paquete con Scapy cuesta ~0,2 ms y a 2.000 paquetes/s consume por sí solo cerca
de la mitad de un núcleo. Este módulo lee con `struct` solo las cabeceras que necesita
`PacketEvent` en los casos comunes (Ethernet/VLAN, ARP, IPv4, IPv6 sin extensiones, TCP, UDP,
ICMP, DNS) y, ante cualquier caso raro (fragmentos, cabeceras de extensión IPv6, DHCP, DNS sobre
TCP, otros ethertypes, tramas truncadas), delega en `parser.parse_packet` de Scapy. Así el
resultado es idéntico al de Scapy (lo comprueba `tests/test_fastparse.py`) y solo cambia el coste.

Como en `parser.py`, el payload solo se lee en memoria para SNI, Host de HTTP y DNS: nunca se
copia al evento.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

# isort: off
from app.capture import scapy_compat  # noqa: F401 - antes de Scapy
from scapy.layers.l2 import Ether
from scapy.packet import Packet
from scapy.pton_ntop import inet_ntop
# isort: on

from app.capture.parser import (
    LocalIdentity,
    _clean_name,
    _direction,
    extract_http_host,
    extract_sni,
    parse_packet,
)
from app.models.events import PacketEvent, VisibilityScope

_IP_PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
_VLAN_TYPES = (0x8100, 0x88A8)
_DNS_PORTS = (53, 5353)
# Puertos donde Scapy disecciona capas propias (DHCP/BOOTP, LLMNR, NetBIOS): se delega en él.
_SCAPY_UDP_PORTS = frozenset({67, 68, 137, 138, 5355})
_MAX_DNS_ANSWERS = 16
_U16 = struct.Struct("!H")
_DNS_RR = struct.Struct("!HHIH")


class _FallbackError(Exception):
    """El caso no es común: lo resuelve Scapy."""


@dataclass(slots=True)
class RawFrame:
    """Trama tal como la entrega libpcap/Npcap, sin diseccionar."""

    data: bytes
    ts: float
    wirelen: int | None = None
    link: type[Packet] = Ether  # clase de capa 2 de Scapy (para delegar en él)


def _u16(data: bytes, pos: int) -> int:
    value: int = _U16.unpack_from(data, pos)[0]
    return value


def _dns_name(data: bytes, pos: int) -> tuple[bytes, int]:
    """Nombre DNS con punteros de compresión; devuelve (b"a.b.", posición tras el nombre)."""
    labels: list[bytes] = []
    end: int | None = None
    jumps = 0
    while True:
        if pos >= len(data):
            raise _FallbackError
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if length & 0xC0 == 0xC0:
            if pos + 1 >= len(data) or jumps > 32:
                raise _FallbackError
            if end is None:
                end = pos + 2
            pos = ((length & 0x3F) << 8) | data[pos + 1]
            jumps += 1
            continue
        if length & 0xC0:
            raise _FallbackError  # tipos de etiqueta reservados
        label = data[pos + 1 : pos + 1 + length]
        if len(label) != length:
            raise _FallbackError
        labels.append(label)
        pos += 1 + length
    return b".".join(labels) + b".", (end if end is not None else pos)


def _dns_fields(event: PacketEvent, payload: bytes, sport: int) -> None:
    if len(payload) < 12:
        raise _FallbackError
    flags, qdcount, ancount = struct.unpack_from("!HHH", payload, 2)
    pos = 12
    for index in range(qdcount):
        name, pos = _dns_name(payload, pos)
        if pos + 4 > len(payload):
            raise _FallbackError
        if index == 0:
            event.dns_query = _clean_name(name)
            event.dns_qtype = _u16(payload, pos)
        pos += 4
    qr = flags >> 15
    event.dns_response = bool(qr)
    if qr:
        event.dns_rcode = flags & 0xF
    for index in range(ancount):
        name, pos = _dns_name(payload, pos)
        if pos + _DNS_RR.size > len(payload):
            raise _FallbackError
        rtype, _cls, _ttl, rdlength = _DNS_RR.unpack_from(payload, pos)
        pos += _DNS_RR.size
        rdata = payload[pos : pos + rdlength]
        if len(rdata) != rdlength:
            raise _FallbackError
        pos += rdlength
        if index >= _MAX_DNS_ANSWERS:
            continue
        if rtype == 1 and rdlength == 4:
            event.dns_answers.append(socket.inet_ntoa(rdata))
        elif rtype == 28 and rdlength == 16:
            event.dns_answers.append(inet_ntop(socket.AF_INET6, rdata))
        else:
            if rtype in (1, 28):
                raise _FallbackError  # dirección con longitud anómala
            continue
        if sport == 5353 and not event.hostname:
            host = _clean_name(name)
            if host and host.endswith(".local"):
                event.hostname = host.removesuffix(".local")


def _transport(event: PacketEvent, data: bytes, pos: int, end: int, proto: int) -> None:
    if proto == 6:
        if pos + 20 > end:
            raise _FallbackError
        sport, dport = struct.unpack_from("!HH", data, pos)
        offset = (data[pos + 12] >> 4) * 4
        if offset < 20 or pos + offset > end:
            raise _FallbackError
        flags = ((data[pos + 12] & 0x01) << 8) | data[pos + 13]
        payload = data[pos + offset : end]
        if payload and (sport == 53 or dport == 53):
            raise _FallbackError  # DNS sobre TCP (prefijo de longitud): lo resuelve Scapy
        event.src_port, event.dst_port = sport, dport
        event.tcp_flags = "".join(c for bit, c in enumerate("FSRPAUECN") if flags >> bit & 1)
        if payload:
            event.sni = extract_sni(payload)
            if event.sni is None:
                event.http_host = extract_http_host(payload)
    elif proto == 17:
        if pos + 8 > end:
            raise _FallbackError
        sport, dport, length = struct.unpack_from("!HHH", data, pos)
        if length < 8 or pos + length > end:
            raise _FallbackError
        if sport in _SCAPY_UDP_PORTS or dport in _SCAPY_UDP_PORTS:
            raise _FallbackError
        event.src_port, event.dst_port = sport, dport
        payload = data[pos + 8 : pos + length]
        if payload and (sport in _DNS_PORTS or dport in _DNS_PORTS):
            _dns_fields(event, payload, sport)
    elif proto == 1 and pos >= end:
        event.protocol = "OTHER"  # sin cabecera ICMP: Scapy no ve capa ICMP


def _fast(frame: RawFrame, event: PacketEvent) -> None:
    data = frame.data
    if frame.link is not Ether or len(data) < 14:
        raise _FallbackError
    event.dst_mac = data[0:6].hex(":")
    event.src_mac = data[6:12].hex(":")
    etype = _u16(data, 12)
    pos = 14
    while etype in _VLAN_TYPES:
        if pos + 4 > len(data):
            raise _FallbackError
        etype = _u16(data, pos + 2)
        pos += 4

    if etype == 0x0806:  # ARP
        if pos + 28 > len(data) or data[pos : pos + 6] != b"\x00\x01\x08\x00\x06\x04":
            raise _FallbackError
        event.protocol = "ARP"
        event.src_mac = data[pos + 8 : pos + 14].hex(":")
        event.src_ip = socket.inet_ntoa(data[pos + 14 : pos + 18])
        event.dst_ip = socket.inet_ntoa(data[pos + 24 : pos + 28])
        return
    if etype == 0x0800:  # IPv4
        if pos + 20 > len(data) or data[pos] >> 4 != 4:
            raise _FallbackError
        ihl = (data[pos] & 0x0F) * 4
        total = _u16(data, pos + 2)
        if ihl < 20 or total < ihl or pos + total > len(data):
            raise _FallbackError
        if _u16(data, pos + 6) & 0x3FFF:
            raise _FallbackError  # fragmento
        proto = data[pos + 9]
        event.ip_version = 4
        event.src_ip = socket.inet_ntoa(data[pos + 12 : pos + 16])
        event.dst_ip = socket.inet_ntoa(data[pos + 16 : pos + 20])
        event.protocol = _IP_PROTOCOLS.get(proto, "OTHER")
        _transport(event, data, pos + ihl, pos + total, proto)
        return
    if etype == 0x86DD:  # IPv6
        if pos + 40 > len(data) or data[pos] >> 4 != 6:
            raise _FallbackError
        plen = _u16(data, pos + 4)
        nh = data[pos + 6]
        end = pos + 40 + plen
        if plen == 0 or end > len(data) or nh not in _IP_PROTOCOLS:
            raise _FallbackError  # jumbograma, truncado o cabeceras de extensión
        event.ip_version = 6
        event.src_ip = inet_ntop(socket.AF_INET6, data[pos + 8 : pos + 24])
        event.dst_ip = inet_ntop(socket.AF_INET6, data[pos + 24 : pos + 40])
        event.protocol = _IP_PROTOCOLS[nh]
        _transport(event, data, pos + 40, end, nh)
        return
    raise _FallbackError  # LLDP, EAPOL, PPPoE, 802.3/LLC...


def parse_frame(
    frame: RawFrame,
    *,
    local: LocalIdentity,
    iface: str | None = None,
    scope: VisibilityScope = "host_local",
) -> PacketEvent:
    """Equivalente a `parse_packet(frame.link(frame.data))`, sin diseccionar en el caso común."""
    event = PacketEvent(
        ts=frame.ts,
        length=frame.wirelen or len(frame.data),
        protocol="OTHER",
        iface=iface,
        scope=scope,
    )
    try:
        _fast(frame, event)
    except (_FallbackError, struct.error, IndexError, OSError, ValueError):
        pkt = frame.link(frame.data)
        pkt.time = frame.ts
        if frame.wirelen:
            pkt.wirelen = frame.wirelen
        return parse_packet(pkt, local=local, iface=iface, scope=scope)
    _direction(event, local)
    return event
