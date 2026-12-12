"""El parser ligero debe dar exactamente el mismo evento que el parser de Scapy (D-10)."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

# isort: off
from app.capture import scapy_compat  # noqa: F401
import scapy.all  # noqa: F401 - todas las capas, como en la ruta en vivo
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Packet, Raw
from scapy.data import DLT_RAW_ALT as DLT_RAW_IPV4
from scapy.utils import PcapReader, RawPcapReader, rdpcap, wrpcap, wrpcapng
# isort: on

import app.capture.fastparse as fastparse
from app.capture.fastparse import RawFrame, parse_frame
from app.capture.parser import LocalIdentity, parse_packet
from app.capture.sources import PcapFileSource
from tests.conftest import FIXTURES

LOCAL = LocalIdentity.of(["192.168.1.10"], ["02:00:00:00:00:10"])
ETH = Ether(src="02:00:00:00:00:10", dst="02:00:00:00:00:01")
CLIENT_HELLO_SNI = bytes.fromhex(
    "160301003d010000390303" + "00" * 32 + "000002c02f0100000e0000000a0008000005" + b"a.com".hex()
)


def _scapy(data: bytes, ts: float, wirelen: int | None = None) -> Any:
    pkt = Ether(data)
    pkt.time = ts
    if wirelen:
        pkt.wirelen = wirelen
    return parse_packet(pkt, local=LOCAL, iface="eth0")


def _outcome(fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except Exception as exc:
        return type(exc)


def _assert_same(pkt: Packet) -> None:
    data = bytes(pkt)
    fast = parse_frame(RawFrame(data, 1.5), local=LOCAL, iface="eth0")
    assert fast == _scapy(data, 1.5)


def test_every_fixture_packet_matches_scapy_and_uses_the_fast_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fallbacks: list[Any] = []

    def counting_parse(pkt: Any, **kw: Any) -> Any:
        fallbacks.append(pkt)
        return parse_packet(pkt, **kw)

    monkeypatch.setattr(fastparse, "parse_packet", counting_parse)
    total = 0
    for path in sorted(FIXTURES.glob("*.pcap")):
        raw_reader = RawPcapReader(str(path))
        with PcapReader(str(path)) as reader:
            for pkt, (data, meta) in zip(reader, raw_reader, strict=True):
                ts = float(pkt.time)
                frame = RawFrame(data, ts, meta.wirelen)
                assert parse_frame(frame, local=LOCAL) == parse_packet(pkt, local=LOCAL), (
                    path.name,
                    total,
                )
                total += 1
        raw_reader.close()

    assert total == 393
    # Solo las tramas DHCP de los fixtures pasan por Scapy; el resto va por la ruta rápida.
    assert len(fallbacks) <= 4


@pytest.mark.parametrize(
    "pkt",
    [
        ETH / IP(src="192.168.1.10", dst="203.0.113.5") / TCP(sport=50000, dport=443, flags="S"),
        ETH / IP(dst="203.0.113.5") / TCP(dport=443, flags=0),
        ETH / IP(dst="203.0.113.5") / TCP(dport=443, flags="FSRPAUEC"),
        ETH / IP(dst="203.0.113.5") / TCP(dport=443, flags=0x1FF),
        ETH / IP(dst="203.0.113.5") / TCP(dport=443, flags="PA") / Raw(CLIENT_HELLO_SNI),
        ETH
        / IP(dst="203.0.113.5")
        / TCP(dport=80, flags="PA")
        / Raw(b"GET / HTTP/1.1\r\nHost: X.example:8080\r\n\r\n"),
        ETH / Dot1Q(vlan=10) / IP(dst="203.0.113.5") / UDP(sport=5000, dport=9999) / Raw(b"x"),
        ETH / Dot1Q(vlan=10) / Dot1Q(vlan=20) / IP(dst="10.0.0.1") / ICMP(),
        ETH / IP(dst="203.0.113.5", proto=1),
        ETH / IP(dst="203.0.113.5", options=b"\x01\x01\x01\x00") / UDP(dport=1234),
        ETH / IP(dst="203.0.113.5", flags="MF") / UDP(dport=1234) / Raw(b"a" * 40),
        ETH / IP(dst="203.0.113.5", frag=10, proto=17) / Raw(b"b" * 40),
        ETH / IP(dst="192.168.1.10", proto=47) / Raw(b"gre"),
        ETH / IP(dst="224.0.0.1", proto=2) / Raw(b"\x11\x64\xee\x9b\x00\x00\x00\x00"),
        ETH / IPv6(dst="2001:db8::1") / TCP(dport=443, flags="SA"),
        ETH
        / IPv6(src="fe80::1", dst="ff02::fb")
        / UDP(sport=5353, dport=5353)
        / DNS(qr=1, an=DNSRR(rrname="laptop.local", type="AAAA", rdata="fe80::1")),
        ETH / IPv6(dst="::ffff:192.0.2.1") / UDP(dport=1000),
        ETH
        / IPv6(dst="2001:db8::1")
        / IPv6ExtHdrHopByHop()
        / UDP(dport=53)
        / DNS(qd=DNSQR(qname="h.example")),
        ETH
        / IP(dst="192.168.1.1")
        / UDP(sport=40000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="Example.COM", qtype="AAAA")),
        ETH
        / IP(src="192.168.1.1")
        / UDP(sport=53, dport=40000)
        / DNS(qr=1, rcode=3, qd=DNSQR(qname="nx.example")),
        ETH
        / IP(src="192.168.1.1")
        / UDP(sport=53, dport=40000)
        / DNS(
            qr=1,
            qd=DNSQR(qname="a.example"),
            an=DNSRR(rrname="a.example", rdata="198.51.100.7")
            / DNSRR(rrname="a.example", type="CNAME", rdata="b.example")
            / DNSRR(rrname="b.example", rdata="198.51.100.8"),
        ),
        ETH
        / IP(src="192.168.1.20", dst="224.0.0.251")
        / UDP(sport=5353, dport=5353)
        / DNS(qr=1, an=DNSRR(rrname="printer.local", rdata="192.168.1.20")),
        ETH
        / IP(dst="192.168.1.1")
        / TCP(sport=40000, dport=53, flags="PA")
        / DNS(qd=DNSQR(qname="tcp.example")),
        ETH / IP(dst="192.168.1.1") / UDP(sport=40000, dport=53) / Raw(b"\x00\x01"),
        ETH
        / IP(src="0.0.0.0", dst="255.255.255.255")  # noqa: S104 - DHCP sin IP aún
        / UDP(sport=68, dport=67)
        / BOOTP(chaddr=b"\x02" * 6)
        / DHCP(options=[("message-type", "request"), ("hostname", b"mi-pc"), "end"]),
        ETH / ARP(psrc="192.168.1.10", pdst="192.168.1.1", hwsrc="02:00:00:00:00:10"),
        Ether(src="02:00:00:00:00:02", dst="01:80:c2:00:00:0e", type=0x88CC)
        / Raw(b"\x02\x07\x04" + b"\x00" * 20),
        Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:10") / Raw(b"\x00" * 30),
    ],
    ids=lambda p: p.summary()[:60],
)
def test_edge_cases_match_scapy(pkt: Packet) -> None:
    _assert_same(pkt)


def test_padded_short_frame_ignores_ethernet_padding() -> None:
    pkt = ETH / IP(dst="203.0.113.5") / TCP(dport=443, flags="A")
    data = bytes(pkt) + b"\x00" * 6  # relleno hasta 60 bytes
    assert parse_frame(RawFrame(data, 2.0), local=LOCAL, iface="eth0") == _scapy(data, 2.0)


@pytest.mark.parametrize("cut", [6, 13, 20, 30, 40, 50])
def test_truncated_frames_match_scapy(cut: int) -> None:
    pkt = (
        ETH / IP(dst="192.168.1.1") / UDP(sport=40000, dport=53) / DNS(qd=DNSQR(qname="x.example"))
    )
    data = bytes(pkt)[:cut]
    assert _outcome(lambda: parse_frame(RawFrame(data, 3.0), local=LOCAL, iface="eth0")) == (
        _outcome(lambda: _scapy(data, 3.0))
    )  # con < 14 bytes ambos fallan igual (el agente lo cuenta como malformado)


def test_wirelen_is_used_for_the_length() -> None:
    data = bytes(ETH / IP(dst="203.0.113.5") / UDP(dport=1))
    event = parse_frame(RawFrame(data, 1.0, wirelen=1514), local=LOCAL)
    assert event.length == 1514
    assert event.direction == "outbound"


def _import_events(source: PcapFileSource, *, fast: bool) -> list[Any]:
    if not fast:
        packets = [p for p in source.packets() if p is not None]
        return [parse_packet(p, local=LOCAL, scope=source.scope) for p in packets]
    return [parse_frame(f, local=LOCAL, scope=source.scope) for f in source.frames()]


def _sample_packets() -> list[Packet]:
    packets: list[Packet] = []
    for path in sorted(FIXTURES.glob("*.pcap")):
        packets.extend(rdpcap(str(path)))
    return packets


@pytest.mark.parametrize("path", sorted(FIXTURES.glob("*.pcap")), ids=lambda p: p.name)
def test_pcap_import_fast_path_matches_scapy(path: Path) -> None:
    source = PcapFileSource(path)
    assert _import_events(source, fast=True) == _import_events(source, fast=False)


@pytest.mark.parametrize("kind", ["pcapng", "nanosegundos", "ip_crudo"])
def test_pcap_import_fast_path_handles_other_formats(kind: str, tmp_path: Path) -> None:
    """pcapng, marcas en nanosegundos y enlace sin Ethernet (DLT_RAW) dan los mismos eventos."""
    packets = _sample_packets()
    path = tmp_path / f"muestra.{kind}"
    if kind == "pcapng":
        wrpcapng(str(path), packets)
    elif kind == "nanosegundos":
        wrpcap(str(path), packets, nano=True)
    else:
        wrpcap(str(path), [p[IP] for p in packets if IP in p], linktype=DLT_RAW_IPV4)
    source = PcapFileSource(path)
    fast = _import_events(source, fast=True)
    assert fast and fast == _import_events(source, fast=False)
