import pytest

from app.analyzers.classify import address_kind, is_local_address, traffic_scope
from app.analyzers.devices import DeviceInventory
from app.analyzers.flows import FlowTable
from app.analyzers.oui import LOCALLY_ADMINISTERED, vendor_for
from app.analyzers.services import service_name
from app.capture.parser import LocalIdentity, parse_packet
from app.capture.sources import PcapFileSource
from app.models.events import PacketEvent
from tests.conftest import FIXTURES, load_expected


def _events(name: str) -> list[PacketEvent]:
    local = LocalIdentity.of(load_expected(name)["local_ips"])
    source = PcapFileSource(FIXTURES / f"{name}.pcap")
    return [parse_packet(p, local=local, scope=source.scope) for p in source.packets() if p]


@pytest.mark.parametrize(
    ("ip", "kind"),
    [
        ("10.1.2.3", "private"),
        ("172.16.0.1", "private"),
        ("172.32.0.1", "public"),
        ("192.168.1.10", "private"),
        ("169.254.10.1", "link_local"),
        ("fe80::1", "link_local"),
        ("224.0.0.251", "multicast"),
        ("ff02::1", "multicast"),
        ("255.255.255.255", "broadcast"),
        ("fd12:3456::1", "ula"),
        ("127.0.0.1", "loopback"),
        ("0.0.0.0", "unspecified"),  # noqa: S104
        ("8.8.8.8", "public"),
        ("203.0.113.5", "public"),  # documentación: tratada como Internet en los fixtures
        ("2001:db8::1", "public"),
        ("no-es-ip", "invalid"),
    ],
)
def test_address_kind(ip: str, kind: str) -> None:
    assert address_kind(ip) == kind


def test_traffic_scope() -> None:
    assert traffic_scope("192.168.1.10", "192.168.1.20") == "local"
    assert traffic_scope("192.168.1.10", "224.0.0.22") == "local"
    assert traffic_scope("192.168.1.10", "8.8.8.8") == "internet"
    assert traffic_scope("8.8.8.8", "fd00::1") == "internet"
    assert is_local_address("fd00::1")
    assert not is_local_address(None)


@pytest.mark.parametrize(
    ("args", "name"),
    [
        (("TCP", 50000, 443), "HTTPS"),
        (("UDP", 53001, 53), "DNS"),
        (("UDP", 50000, 443), "QUIC"),
        (("TCP", 445, 50002), "SMB"),
        (("TCP", 50000, 9999), "TCP/9999"),
        (("ICMP", None, None), "ICMP"),
        (("ARP", None, None), "ARP"),
    ],
)
def test_service_name(args: tuple[str, int | None, int | None], name: str) -> None:
    assert service_name(*args) == name


def test_vendor_lookup() -> None:
    assert vendor_for("08:00:27:aa:bb:cc") == "Oracle VirtualBox"
    assert vendor_for("02:00:00:00:00:10") == LOCALLY_ADMINISTERED
    assert vendor_for(None) is None


def test_flows_from_basic_mix() -> None:
    expected = load_expected("basic_mix")
    table = FlowTable()
    for event in _events("basic_mix"):
        table.update(event)
    flows = table.expire(now=0, force=True)

    assert len(flows) == expected["flows"]
    assert sum(f.bytes for f in flows) == expected["total_bytes"]  # todos son IP o ARP
    https = next(f for f in flows if f.service == "HTTPS")
    assert (https.src_ip, https.dst_ip, https.dst_port) == ("192.168.1.10", "203.0.113.5", 443)
    assert https.domain == "www.example.com"
    assert https.scope == "internet"
    assert https.direction == "outbound"
    assert (https.packets_out, https.packets_in) == (
        5,
        6,
    )  # S, A, ClientHello, A, FA / SA, 4 datos, FA
    assert https.tcp_closed
    http = next(f for f in flows if f.service == "HTTP")
    assert http.domain == "portal.example.org"
    smb = next(f for f in flows if f.service == "SMB")
    assert smb.scope == "local"
    rdp = next(f for f in flows if f.service == "RDP")
    assert rdp.direction == "inbound"
    assert rdp.src_ip == "198.51.100.77"
    assert sum(f.bytes for f in flows if f.scope == "internet") == expected["internet_bytes"]


def test_syn_ack_first_keeps_client_as_origin() -> None:
    table = FlowTable()
    table.update(
        PacketEvent(
            ts=1,
            length=60,
            protocol="TCP",
            src_ip="203.0.113.5",
            src_port=443,
            dst_ip="192.168.1.10",
            dst_port=50000,
            tcp_flags="SA",
            direction="inbound",
        )
    )
    flow = table.expire(now=1, force=True)[0]

    assert (flow.src_ip, flow.dst_port, flow.direction) == ("192.168.1.10", 443, "outbound")


def test_flow_idle_timeout_and_active_split() -> None:
    table = FlowTable()
    base = {
        "protocol": "UDP",
        "src_ip": "192.168.1.10",
        "src_port": 5000,
        "dst_ip": "198.51.100.1",
        "dst_port": 9000,
        "length": 100,
    }
    table.update(PacketEvent(ts=0, **base))  # type: ignore[arg-type]
    assert table.expire(now=30) == []
    assert len(table.expire(now=61)) == 1

    closed_total = []
    for t in range(0, 700, 10):
        _, closed = table.update(PacketEvent(ts=float(t), **base))  # type: ignore[arg-type]
        closed_total.extend(closed)
    assert len(closed_total) == 2  # cortes por duración máxima (300 s)


def test_device_inventory_basic_mix() -> None:
    expected = load_expected("basic_mix")
    inventory = DeviceInventory()
    for event in _events("basic_mix"):
        inventory.observe(event)
    devices, new = inventory.drain()

    assert sorted(new) == sorted(expected["devices_by_mac"])
    by_mac = {d.mac: d for d in devices}
    host = by_mac["02:00:00:00:00:10"]
    assert host.is_local_host
    assert host.ips == {"192.168.1.10", "fe80::10"}
    gw = by_mac["02:00:00:00:00:01"]
    assert gw.ips == {"192.168.1.1"}  # nunca las IP públicas que hay detrás
    assert not gw.is_local_host
    peer = by_mac["02:00:00:00:00:20"]
    assert peer.hostname == "laptop-ana"
    assert peer.ips == {"192.168.1.20"}
    assert inventory.lan_device_for_ip("192.168.1.20") == peer.mac
    # Los contadores son incrementales: un segundo drain no repite nada.
    assert inventory.drain() == ([], [])
