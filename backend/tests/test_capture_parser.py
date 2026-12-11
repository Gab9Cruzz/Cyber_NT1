from collections import Counter

import pytest

from app.capture.parser import LocalIdentity, extract_http_host, extract_sni, parse_packet
from app.capture.sources import PcapFileSource
from app.models.events import PacketEvent
from tests.conftest import FIXTURES, load_expected


def _events(name: str) -> list[PacketEvent]:
    expected = load_expected(name)
    local = LocalIdentity.of(expected["local_ips"])
    source = PcapFileSource(FIXTURES / f"{name}.pcap")
    return [
        parse_packet(pkt, local=local, scope=source.scope)
        for pkt in source.packets()
        if pkt is not None
    ]


@pytest.mark.parametrize("name", ["basic_mix", "port_scan", "beaconing", "dns_suspicious"])
def test_pcap_counts_match_expected_exactly(name: str) -> None:
    expected = load_expected(name)
    events = _events(name)

    by_proto: Counter[str] = Counter()
    bytes_proto: Counter[str] = Counter()
    by_dir: Counter[str] = Counter()
    bytes_dir: Counter[str] = Counter()
    for e in events:
        by_proto[e.protocol] += 1
        bytes_proto[e.protocol] += e.length
        by_dir[e.direction] += 1
        bytes_dir[e.direction] += e.length

    assert len(events) == expected["total_packets"]
    assert sum(e.length for e in events) == expected["total_bytes"]
    assert dict(by_proto) == expected["packets_by_protocol"]
    assert dict(bytes_proto) == expected["bytes_by_protocol"]
    assert dict(by_dir) == expected["packets_by_direction"]
    assert dict(bytes_dir) == expected["bytes_by_direction"]


def test_basic_mix_application_metadata() -> None:
    expected = load_expected("basic_mix")
    events = _events("basic_mix")

    assert sorted({e.sni for e in events if e.sni}) == expected["sni"]
    assert sorted({e.http_host for e in events if e.http_host}) == expected["http_hosts"]
    assert sorted({e.dns_query for e in events if e.dns_query}) == expected["dns_queries"]
    hostnames = {e.hostname: e.src_mac for e in events if e.hostname}
    assert hostnames == expected["hostnames"]
    response = next(e for e in events if e.dns_response and e.dns_query == "www.example.com")
    assert response.dns_answers == ["203.0.113.5"]
    assert response.dns_rcode == 0


def test_event_fields_for_tcp_packet() -> None:
    syn = next(e for e in _events("basic_mix") if e.tcp_flags == "S" and e.dst_port == 443)

    assert (syn.src_ip, syn.dst_ip, syn.src_port, syn.dst_port) == (
        "192.168.1.10",
        "203.0.113.5",
        50000,
        443,
    )
    assert syn.protocol == "TCP"
    assert syn.direction == "outbound"
    assert syn.ip_version == 4
    assert syn.scope == "pcap_file"
    assert syn.length == 54


def test_events_never_carry_payload() -> None:
    for event in _events("basic_mix"):
        serialized = event.to_json()
        assert "\\u0017" not in serialized  # bytes del cuerpo TLS
        assert "index.html" not in serialized  # ruta de la petición HTTP
        assert len(serialized) < 600


def test_event_json_roundtrip() -> None:
    event = _events("basic_mix")[3]

    assert PacketEvent.from_json(event.to_json()) == event


def test_event_rejects_unknown_schema_version() -> None:
    with pytest.raises(ValueError, match="Versión de esquema"):
        PacketEvent.from_json('{"v": 99, "ts": 1, "length": 1, "protocol": "TCP"}')


@pytest.mark.parametrize(
    "data",
    [b"", b"\x16\x03\x01", b"\x17\x03\x03\x00\x10" + b"\x00" * 16, b"\x16\x03\x01\x00\x05\x01\x00"],
)
def test_extract_sni_rejects_non_client_hello(data: bytes) -> None:
    assert extract_sni(data) is None


def test_extract_http_host_strips_port() -> None:
    request = b"GET / HTTP/1.1\r\nHost: Example.ORG:8080\r\n\r\n"

    assert extract_http_host(request) == "example.org"
    assert extract_http_host(b"\x16\x03\x01garbage") is None
