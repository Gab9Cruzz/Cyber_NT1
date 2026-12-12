"""Genera los pcaps de prueba de forma determinista (D-11).

Uso (desde la raíz del repositorio):
    backend\\.venv\\Scripts\\python.exe tests\\fixtures\\generate.py

Cada pcap va acompañado de `<nombre>.expected.json` con los conteos exactos, calculados aquí al
construir cada paquete (no con el parser de NetSentinel), para que sirvan de oráculo independiente.
Solo se usan direcciones de documentación (RFC 5737, RFC 3849) y privadas (RFC 1918).
"""

from __future__ import annotations

import json
import logging
import random
import string
import struct
from collections import Counter
from pathlib import Path

logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.layers.dhcp import BOOTP, DHCP  # noqa: E402
from scapy.layers.dns import DNS, DNSQR, DNSRR  # noqa: E402
from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import ICMPv6ND_NS, IPv6  # noqa: E402
from scapy.layers.l2 import ARP, Ether  # noqa: E402
from scapy.packet import Packet, Raw  # noqa: E402
from scapy.utils import wrpcap  # noqa: E402

OUT = Path(__file__).resolve().parent
T0 = 1767261600.0  # 2026-01-01T10:00:00Z

HOST_IP, HOST_MAC = "192.168.1.10", "02:00:00:00:00:10"
GW_IP, GW_MAC = "192.168.1.1", "02:00:00:00:00:01"
PEER_IP, PEER_MAC = "192.168.1.20", "02:00:00:00:00:20"
BCAST = "ff:ff:ff:ff:ff:ff"


def client_hello(sni: str) -> bytes:
    """ClientHello TLS 1.2 mínimo con la extensión server_name."""
    name = sni.encode()
    sni_ext = struct.pack("!HHHBH", 0, len(name) + 5, len(name) + 3, 0, len(name)) + name
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext
    body = (
        b"\x03\x03"
        + bytes(range(32))  # random fijo
        + b"\x00"  # session_id vacío
        + b"\x00\x02\x13\x01"  # una cipher suite
        + b"\x01\x00"  # compresión nula
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


class Capture:
    """Acumula paquetes con su etiqueta esperada (protocolo y dirección)."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.packets: list[Packet] = []
        self.labels: list[tuple[str, str]] = []
        self.t = T0

    def add(self, pkt: Packet, protocol: str, direction: str, dt: float = 0.01) -> None:
        self.t += dt
        pkt.time = round(self.t, 6)
        self.packets.append(pkt)
        self.labels.append((protocol, direction))

    def tcp(
        self,
        src: tuple[str, str, int],
        dst: tuple[str, str, int],
        flags: str,
        direction: str,
        payload: bytes = b"",
        dt: float = 0.01,
    ) -> None:
        (smac, sip, sport), (dmac, dip, dport) = src, dst
        pkt = Ether(src=smac, dst=dmac) / IP(src=sip, dst=dip) / TCP(
            sport=sport, dport=dport, flags=flags, seq=1000, ack=1 if "A" in flags else 0
        )
        if payload:
            pkt = pkt / Raw(payload)
        self.add(pkt, "TCP", direction, dt)

    def write(self, extra: dict[str, object]) -> None:
        wrpcap(str(OUT / f"{self.name}.pcap"), self.packets)
        sizes = [len(bytes(p)) for p in self.packets]
        by_proto: Counter[str] = Counter()
        bytes_proto: Counter[str] = Counter()
        by_dir: Counter[str] = Counter()
        bytes_dir: Counter[str] = Counter()
        for (proto, direction), size in zip(self.labels, sizes, strict=True):
            by_proto[proto] += 1
            bytes_proto[proto] += size
            by_dir[direction] += 1
            bytes_dir[direction] += size
        expected = {
            "local_ips": [HOST_IP, "fe80::10"],
            "total_packets": len(self.packets),
            "total_bytes": sum(sizes),
            "packets_by_protocol": dict(sorted(by_proto.items())),
            "bytes_by_protocol": dict(sorted(bytes_proto.items())),
            "packets_by_direction": dict(sorted(by_dir.items())),
            "bytes_by_direction": dict(sorted(bytes_dir.items())),
            **extra,
        }
        path = OUT / f"{self.name}.expected.json"
        path.write_text(json.dumps(expected, indent=2, ensure_ascii=False) + "\n", "utf-8")
        print(f"{self.name}: {len(self.packets)} paquetes, {sum(sizes)} bytes")


def _is_internet(pkt: Packet) -> bool:
    """Internet = algún extremo fuera de los rangos locales usados en estos pcaps."""
    if IP not in pkt:
        return False
    local_prefixes = ("192.168.", "224.", "255.", "0.")
    return not all(ip.startswith(local_prefixes) for ip in (pkt[IP].src, pkt[IP].dst))


def basic_mix() -> None:
    c = Capture("basic_mix")
    host = (HOST_MAC, HOST_IP)
    gw_mac = GW_MAC

    c.add(Ether(src=HOST_MAC, dst=BCAST) / ARP(op=1, hwsrc=HOST_MAC, psrc=HOST_IP, pdst=GW_IP),
          "ARP", "outbound")
    c.add(Ether(src=GW_MAC, dst=HOST_MAC)
          / ARP(op=2, hwsrc=GW_MAC, psrc=GW_IP, hwdst=HOST_MAC, pdst=HOST_IP), "ARP", "inbound")

    # DNS
    c.add(Ether(src=HOST_MAC, dst=gw_mac) / IP(src=HOST_IP, dst=GW_IP) / UDP(sport=53001, dport=53)
          / DNS(id=1, rd=1, qd=DNSQR(qname="www.example.com", qtype="A")), "UDP", "outbound")
    c.add(Ether(src=gw_mac, dst=HOST_MAC) / IP(src=GW_IP, dst=HOST_IP) / UDP(sport=53, dport=53001)
          / DNS(id=1, qr=1, rd=1, ra=1, qd=DNSQR(qname="www.example.com", qtype="A"),
                an=DNSRR(rrname="www.example.com", type="A", ttl=300, rdata="203.0.113.5")),
          "UDP", "inbound")

    # HTTPS con SNI
    cli = (*host, 50000)
    srv = (gw_mac, "203.0.113.5", 443)
    srv_from = (gw_mac, "203.0.113.5", 443)
    c.tcp(cli, srv, "S", "outbound")
    c.tcp(srv_from, (HOST_MAC, HOST_IP, 50000), "SA", "inbound")
    c.tcp(cli, srv, "A", "outbound")
    c.tcp(cli, srv, "PA", "outbound", client_hello("www.example.com"))
    for _ in range(4):
        c.tcp(srv_from, (HOST_MAC, HOST_IP, 50000), "PA", "inbound", b"\x17" * 1400)
    c.tcp(cli, srv, "A", "outbound")
    c.tcp(cli, srv, "FA", "outbound")
    c.tcp(srv_from, (HOST_MAC, HOST_IP, 50000), "FA", "inbound")

    # HTTP en claro
    cli = (*host, 50001)
    web = (gw_mac, "198.51.100.10", 80)
    c.tcp(cli, web, "S", "outbound", dt=0.5)
    c.tcp(web, (HOST_MAC, HOST_IP, 50001), "SA", "inbound")
    c.tcp(cli, web, "A", "outbound")
    c.tcp(cli, web, "PA", "outbound",
          b"GET /index.html HTTP/1.1\r\nHost: portal.example.org\r\nUser-Agent: test\r\n\r\n")
    c.tcp(web, (HOST_MAC, HOST_IP, 50001), "PA", "inbound",
          b"HTTP/1.1 200 OK\r\nContent-Length: 760\r\n\r\n" + b"x" * 760)

    # NTP
    c.add(Ether(src=HOST_MAC, dst=gw_mac) / IP(src=HOST_IP, dst="198.51.100.123")
          / UDP(sport=123, dport=123) / Raw(b"\x23" + b"\x00" * 47), "UDP", "outbound", dt=1)
    c.add(Ether(src=gw_mac, dst=HOST_MAC) / IP(src="198.51.100.123", dst=HOST_IP)
          / UDP(sport=123, dport=123) / Raw(b"\x24" + b"\x00" * 47), "UDP", "inbound")

    # ICMP
    c.add(Ether(src=HOST_MAC, dst=gw_mac) / IP(src=HOST_IP, dst="203.0.113.53")
          / ICMP(type=8, id=7, seq=1) / Raw(b"p" * 32), "ICMP", "outbound")
    c.add(Ether(src=gw_mac, dst=HOST_MAC) / IP(src="203.0.113.53", dst=HOST_IP)
          / ICMP(type=0, id=7, seq=1) / Raw(b"p" * 32), "ICMP", "inbound")

    # IPv6 / ICMPv6 (descubrimiento de vecinos)
    c.add(Ether(src=HOST_MAC, dst="33:33:ff:00:00:01") / IPv6(src="fe80::10", dst="ff02::1:ff00:1")
          / ICMPv6ND_NS(tgt="fe80::1"), "ICMPv6", "outbound")

    # DHCP con nombre de equipo (otro dispositivo de la red, visible por broadcast)
    c.add(Ether(src=PEER_MAC, dst=BCAST) / IP(src="0.0.0.0", dst="255.255.255.255")  # noqa: S104
          / UDP(sport=68, dport=67)
          / BOOTP(chaddr=bytes.fromhex("020000000020"), xid=0x1234)
          / DHCP(options=[("message-type", "request"), ("hostname", b"laptop-ana"), "end"]),
          "UDP", "other")
    # mDNS: el mismo equipo anuncia su nombre
    c.add(Ether(src=PEER_MAC, dst="01:00:5e:00:00:fb") / IP(src=PEER_IP, dst="224.0.0.251")
          / UDP(sport=5353, dport=5353)
          / DNS(qr=1, aa=1, an=DNSRR(rrname="laptop-ana.local", type="A", ttl=120,
                                     rdata=PEER_IP)), "UDP", "other")

    # Tráfico local (SMB) entre este equipo y otro de la LAN
    cli = (*host, 50002)
    smb = (PEER_MAC, PEER_IP, 445)
    c.tcp(cli, smb, "S", "outbound")
    c.tcp(smb, (HOST_MAC, HOST_IP, 50002), "SA", "inbound")
    c.tcp(cli, smb, "A", "outbound")

    # IGMP (protocolo IP 2)
    c.add(Ether(src=HOST_MAC, dst="01:00:5e:00:00:16") / IP(src=HOST_IP, dst="224.0.0.22", proto=2)
          / Raw(b"\x22\x00\xfa\x01\x00\x00\x00\x00"), "IGMP", "outbound")

    # Intento de conexión entrante rechazado
    c.tcp((gw_mac, "198.51.100.77", 41000), (HOST_MAC, HOST_IP, 3389), "S", "inbound")
    c.tcp((HOST_MAC, HOST_IP, 3389), (gw_mac, "198.51.100.77", 41000), "RA", "outbound")

    c.write({
        "sni": ["www.example.com"],
        "http_hosts": ["portal.example.org"],
        "dns_queries": ["www.example.com"],
        "hostnames": {"laptop-ana": PEER_MAC},
        "devices_by_mac": [GW_MAC, HOST_MAC, PEER_MAC],
        # Un flujo por conversación construida arriba: ARP, DNS, HTTPS, HTTP, NTP, ICMP, ICMPv6,
        # DHCP, mDNS, SMB, IGMP y el intento RDP entrante.
        "flows": 12,
        "internet_bytes": sum(
            len(bytes(p)) for p in c.packets if _is_internet(p)
        ),
    })


def port_scan() -> None:
    """Un equipo de la LAN barre 100 puertos de este equipo en ~5 s."""
    c = Capture("port_scan")
    attacker = (PEER_MAC, "192.168.1.66")
    rng = random.Random(42)  # noqa: S311 - determinismo, no criptografía
    ports = rng.sample(range(1, 10000), 100)
    open_ports = {ports[10], ports[50]}
    for port in ports:
        c.tcp((*attacker, 61000), (HOST_MAC, HOST_IP, port), "S", "inbound", dt=0.05)
        reply = "SA" if port in open_ports else "RA"
        c.tcp((HOST_MAC, HOST_IP, port), (*attacker, 61000), reply, "outbound", dt=0.001)
    c.write({"scanner": "192.168.1.66", "target": HOST_IP, "ports_probed": len(ports)})


def beaconing() -> None:
    """Conexiones a un mismo destino cada 60 s (±1 s) durante 20 minutos."""
    c = Capture("beaconing")
    rng = random.Random(7)  # noqa: S311
    dst = (GW_MAC, "203.0.113.99", 8443)
    back = (HOST_MAC, HOST_IP)
    for i in range(20):
        sport = 52000 + i
        cli = (HOST_MAC, HOST_IP, sport)
        gap = 60 + rng.uniform(-1, 1) if i else 0.01
        c.tcp(cli, dst, "S", "outbound", dt=gap)
        c.tcp(dst, (*back, sport), "SA", "inbound")
        c.tcp(cli, dst, "PA", "outbound", b"b" * 120)
        c.tcp(dst, (*back, sport), "PA", "inbound", b"r" * 200)
        c.tcp(cli, dst, "FA", "outbound")
    c.write({"beacon_destination": "203.0.113.99", "beacon_port": 8443, "beacons": 20})


def dns_suspicious() -> None:
    """Consultas con subdominios largos y de alta entropía (patrón de túnel DNS/DGA)."""
    c = Capture("dns_suspicious")
    rng = random.Random(99)  # noqa: S311
    alphabet = string.ascii_lowercase + string.digits
    for i in range(30):
        label = "".join(rng.choice(alphabet) for _ in range(48))
        qname = f"{label}.t.tunnel-example.net"
        c.add(Ether(src=HOST_MAC, dst=GW_MAC) / IP(src=HOST_IP, dst=GW_IP)
              / UDP(sport=54000 + i, dport=53)
              / DNS(id=i, rd=1, qd=DNSQR(qname=qname, qtype="TXT")), "UDP", "outbound", dt=0.5)
        c.add(Ether(src=GW_MAC, dst=HOST_MAC) / IP(src=GW_IP, dst=HOST_IP)
              / UDP(sport=53, dport=54000 + i)
              / DNS(id=i, qr=1, rd=1, ra=1, rcode=3, qd=DNSQR(qname=qname, qtype="TXT")),
              "UDP", "inbound")
    c.write({"suspicious_domain": "tunnel-example.net", "queries": 30})


if __name__ == "__main__":
    basic_mix()
    port_scan()
    beaconing()
    dns_suspicious()
