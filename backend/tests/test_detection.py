import random
from collections.abc import Iterable

import pytest
from sqlalchemy import select

from app.capture.parser import LocalIdentity, parse_packet
from app.capture.sources import PcapFileSource
from app.core.config import Settings
from app.database.session import make_engine, make_sessionmaker
from app.detection.engine import DetectionEngine, build_engine
from app.detection.iocs import Ioc, IocSet
from app.detection.models import AlertCandidate
from app.detection.rules import (
    BeaconingRule,
    IocMatchRule,
    NewDeviceRule,
    PortScanRule,
    SuspiciousDnsRule,
    UnexpectedDestinationRule,
    VolumeAnomalyRule,
    shannon_entropy,
)
from app.detection.store import save_alerts
from app.models.db import Alert
from app.models.events import PacketEvent
from app.worker.pipeline import Pipeline
from app.worker.runner import import_pcap, prepare_pipeline
from tests.conftest import FIXTURES, load_expected

HOST, HOST_MAC = "192.168.1.10", "02:00:00:00:00:10"
GW_MAC = "02:00:00:00:00:01"
REQUIRED_FIELDS = (
    "title", "behavior", "description", "reason", "first_seen", "last_seen", "src_ip",
    "confidence", "severity", "classification", "evidence",
)  # fmt: skip


def run(events: Iterable[PacketEvent], engine: DetectionEngine) -> list[AlertCandidate]:
    pipeline = Pipeline(detector=engine)
    alerts: list[AlertCandidate] = []
    for event in events:
        pipeline.process(event)
    alerts.extend(pipeline.drain(force=True).alerts)
    return alerts


def pcap_events(name: str) -> list[PacketEvent]:
    local = LocalIdentity.of(load_expected(name)["local_ips"])
    source = PcapFileSource(FIXTURES / f"{name}.pcap")
    return [parse_packet(p, local=local, scope=source.scope) for p in source.packets() if p]


def engine_with(*rules: object) -> DetectionEngine:
    return DetectionEngine(list(rules))  # type: ignore[arg-type]


def rule_ids(alerts: list[AlertCandidate]) -> set[str]:
    return {a.rule_id for a in alerts}


def tcp(
    ts: float,
    dst: str,
    dport: int,
    flags: str,
    length: int = 60,
    *,
    src: str = HOST,
    sport: int = 50000,
) -> PacketEvent:
    return PacketEvent(
        ts=ts, length=length, protocol="TCP", src_ip=src, dst_ip=dst, src_port=sport,
        dst_port=dport, tcp_flags=flags, direction="outbound", src_mac=HOST_MAC, dst_mac=GW_MAC,
    )  # fmt: skip


def connection(
    ts: float, dst: str, dport: int, sport: int, payload: int = 120
) -> list[PacketEvent]:
    """Conexión TCP completa: SYN, SYN-ACK, datos en ambos sentidos y cierre."""
    return [
        tcp(ts, dst, dport, "S", sport=sport),
        PacketEvent(ts=ts + 0.01, length=60, protocol="TCP", src_ip=dst, dst_ip=HOST,
                    src_port=dport, dst_port=sport, tcp_flags="SA", direction="inbound"),
        tcp(ts + 0.02, dst, dport, "PA", length=60 + payload, sport=sport),
        PacketEvent(ts=ts + 0.03, length=60 + payload * 2, protocol="TCP", src_ip=dst,
                    dst_ip=HOST, src_port=dport, dst_port=sport, tcp_flags="PA",
                    direction="inbound"),
        tcp(ts + 0.04, dst, dport, "FA", sport=sport),
        PacketEvent(ts=ts + 0.05, length=60, protocol="TCP", src_ip=dst, dst_ip=HOST,
                    src_port=dport, dst_port=sport, tcp_flags="FA", direction="inbound"),
    ]  # fmt: skip


# --- Escaneo de puertos ---------------------------------------------------------------


def test_port_scan_positive() -> None:
    alerts = run(pcap_events("port_scan"), engine_with(PortScanRule()))

    assert rule_ids(alerts) == {"port_scan"}
    alert = alerts[0]
    assert alert.src_ip == "192.168.1.66"
    assert alert.dst_ip == HOST
    assert alert.evidence["distinct_ports"] >= 20
    assert alert.classification == "suspicious"
    assert len([a for a in alerts if a.rule_id == "port_scan"]) == 1  # sin avalancha


def test_port_scan_negative_normal_browsing() -> None:
    # 40 conexiones a 443 en IP distintas de Internet en un minuto: navegar, no escanear.
    events = [tcp(i * 1.0, f"203.0.113.{i}", 443, "S", sport=40000 + i) for i in range(40)]
    assert run(events + pcap_events("basic_mix"), engine_with(PortScanRule())) == []


# --- Beaconing -----------------------------------------------------------------------


def test_beaconing_positive() -> None:
    alerts = run(pcap_events("beaconing"), engine_with(BeaconingRule()))

    assert rule_ids(alerts) == {"beaconing"}
    assert (alerts[0].dst_ip, alerts[0].dst_port) == ("203.0.113.99", 8443)
    assert alerts[0].evidence["cv"] < 0.1


def test_beaconing_negative_irregular_connections() -> None:
    rng = random.Random(3)
    events: list[PacketEvent] = []
    t = 0.0
    for i in range(20):
        t += rng.uniform(5, 300)  # intervalos muy variables: uso humano
        events += connection(t, "198.51.100.40", 443, 52000 + i)
    assert run(events, engine_with(BeaconingRule())) == []


def test_beaconing_ignores_ntp() -> None:
    events = [
        PacketEvent(ts=i * 64.0, length=90, protocol="UDP", src_ip=HOST, dst_ip="198.51.100.123",
                    src_port=123, dst_port=123, direction="outbound")
        for i in range(20)
    ]  # fmt: skip
    pipeline = Pipeline(detector=engine_with(BeaconingRule()))
    alerts = []
    for e in events:
        pipeline.process(e)
        alerts += pipeline.drain(now=e.ts + 61).alerts  # el flujo UDP caduca entre envíos
    assert alerts == []


# --- Volumen anómalo -----------------------------------------------------------------


def _traffic(minutes: int, per_minute: int, start: float = 0.0) -> list[PacketEvent]:
    events = []
    for m in range(minutes):
        for k in range(10):
            events.append(
                PacketEvent(ts=start + m * 60 + k * 5, length=per_minute // 10, protocol="TCP",
                            src_ip=HOST, dst_ip="198.51.100.9", src_port=5000, dst_port=443,
                            tcp_flags="PA", direction="outbound", src_mac=HOST_MAC)
            )  # fmt: skip
    return events


def test_volume_anomaly_positive() -> None:
    rng = random.Random(5)
    events = []
    for m in range(30):
        events += _traffic(1, rng.randint(80_000, 120_000), start=m * 60)
    events += _traffic(1, 200 * 1024 * 1024, start=30 * 60)  # 200 MB en un minuto
    events += _traffic(1, 100_000, start=31 * 60)

    alerts = run(events, engine_with(VolumeAnomalyRule()))

    assert rule_ids(alerts) == {"volume_anomaly"}
    assert alerts[0].evidence["direction"] == "outbound"
    assert alerts[0].evidence["zscore"] > 4


def test_volume_anomaly_negative_steady_traffic() -> None:
    rng = random.Random(6)
    events = []
    for m in range(40):
        events += _traffic(1, rng.randint(80_000, 120_000), start=m * 60)
    assert run(events, engine_with(VolumeAnomalyRule())) == []


# --- DNS sospechoso ------------------------------------------------------------------


def test_suspicious_dns_positive() -> None:
    alerts = run(pcap_events("dns_suspicious"), engine_with(SuspiciousDnsRule()))

    assert rule_ids(alerts) == {"suspicious_dns"}
    assert alerts[0].domain == "tunnel-example.net"
    assert alerts[0].evidence["nxdomain"] > 0
    assert alerts[0].evidence["txt_queries"] > 0


def test_suspicious_dns_negative_cdn_names() -> None:
    names = [f"img{i}.static.example.com" for i in range(30)] + ["www.example.com"]
    events = [
        PacketEvent(ts=float(i), length=80, protocol="UDP", src_ip=HOST, dst_ip="192.168.1.1",
                    src_port=50000 + i, dst_port=53, dns_query=name, dns_qtype=1,
                    dns_response=False, direction="outbound")
        for i, name in enumerate(names)
    ]  # fmt: skip
    assert run(events + pcap_events("basic_mix"), engine_with(SuspiciousDnsRule())) == []


def test_entropy() -> None:
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("k3j9x0q2mz7w5r1t8y4u6") > 4


# --- IOC y correlación ---------------------------------------------------------------

BEACON_IOC = Ioc("ip", "203.0.113.99", 0.95, "lista-pruebas", "C2 de prueba")


def test_ioc_alone_is_never_malicious() -> None:
    alerts = run(pcap_events("basic_mix"), engine_with(
        IocMatchRule(IocSet([Ioc("domain", "example.com", 0.99, "lista-pruebas")]))
    ))  # fmt: skip

    assert rule_ids(alerts) == {"ioc_match"}
    assert all(a.classification == "suspicious" for a in alerts)
    assert all(a.confidence <= 0.8 for a in alerts)


def test_ioc_plus_behavior_is_confirmed_malicious() -> None:
    engine = build_engine(Settings(_env_file=None), iocs=IocSet([BEACON_IOC]))

    alerts = run(pcap_events("beaconing"), engine)

    confirmed = [a for a in alerts if a.classification == "malicious"]
    assert len(confirmed) == 1
    assert confirmed[0].rule_id == "confirmed_threat"
    assert confirmed[0].severity == "critical"
    assert "Conexiones periódicas" in confirmed[0].evidence["behaviors"][0]
    assert {"beaconing", "ioc_match"} <= rule_ids(alerts)


def test_low_confidence_ioc_plus_behavior_is_not_confirmed() -> None:
    weak = Ioc("ip", "203.0.113.99", 0.6, "lista-dudosa")
    engine = build_engine(Settings(_env_file=None), iocs=IocSet([weak]))

    alerts = run(pcap_events("beaconing"), engine)

    assert "confirmed_threat" not in rule_ids(alerts)
    assert all(a.classification != "malicious" for a in alerts)


def test_ioc_negative_no_match() -> None:
    rule = IocMatchRule(IocSet([Ioc("cidr", "100.64.0.0/10", 0.9), Ioc("domain", "evil.test", 1)]))
    assert run(pcap_events("basic_mix"), engine_with(rule)) == []


def test_domain_ioc_groups_subdomains_into_one_alert() -> None:
    rule = IocMatchRule(IocSet([Ioc("domain", "tunnel-example.net", 0.8, "lista-pruebas")]))

    alerts = run(pcap_events("dns_suspicious"), engine_with(rule))

    assert len(alerts) == 1
    assert alerts[0].evidence["indicator"] == "tunnel-example.net"
    assert alerts[0].evidence["matched"].endswith(".t.tunnel-example.net")


def test_ioc_domain_matches_subdomains() -> None:
    iocs = IocSet([Ioc("domain", "example.org", 0.7)])
    assert iocs.match_domain("portal.example.org") is not None
    assert iocs.match_domain("example.org.evil.test") is None
    assert IocSet([Ioc("cidr", "203.0.113.0/24", 0.7)]).match_ip("203.0.113.5") is not None


# --- Dispositivo nuevo ---------------------------------------------------------------


def _arp(ts: float, mac: str, ip: str) -> PacketEvent:
    return PacketEvent(ts=ts, length=42, protocol="ARP", src_mac=mac, dst_mac="ff:ff:ff:ff:ff:ff",
                       src_ip=ip, dst_ip="192.168.1.1", direction="other")  # fmt: skip


def test_new_device_positive_after_learning() -> None:
    events = [
        _arp(0, "02:aa:00:00:00:01", "192.168.1.30"),
        _arp(1200, "08:00:27:12:34:56", "192.168.1.77"),
    ]
    pipeline = Pipeline(detector=engine_with(NewDeviceRule(learning_seconds=600)))
    alerts = []
    for e in events:
        pipeline.process(e)
        alerts += pipeline.drain().alerts

    assert rule_ids(alerts) == {"new_device"}
    assert alerts[0].device_mac == "08:00:27:12:34:56"
    assert "Oracle VirtualBox" in alerts[0].description


def test_new_device_negative_during_learning_and_known() -> None:
    assert run(pcap_events("basic_mix"), engine_with(NewDeviceRule())) == []
    rule = NewDeviceRule(learning_seconds=0)
    rule.known.add("08:00:27:12:34:56")
    rule.started = 0
    assert run([_arp(5000, "08:00:27:12:34:56", "192.168.1.77")], engine_with(rule)) == []


# --- Destino inesperado --------------------------------------------------------------


def test_unexpected_destination_positive() -> None:
    events = connection(0, "198.51.100.66", 4444, 51000, payload=800)

    alerts = run(events, engine_with(UnexpectedDestinationRule()))

    assert rule_ids(alerts) == {"unexpected_destination"}
    assert alerts[0].dst_port == 4444
    assert alerts[0].evidence["resolved_by_dns"] is False


def test_unexpected_destination_negative() -> None:
    events = connection(0, "198.51.100.66", 443, 51000, payload=800)
    events += connection(10, "192.168.1.20", 4444, 51001, payload=800)  # local, no Internet
    events += connection(20, "198.51.100.67", 4444, 51002, payload=10)  # casi sin datos
    assert run(events + pcap_events("basic_mix"), engine_with(UnexpectedDestinationRule())) == []


# --- Campos obligatorios, explicación y persistencia ---------------------------------


def test_every_alert_has_required_fields_and_explanation() -> None:
    engine = build_engine(Settings(_env_file=None), iocs=IocSet([BEACON_IOC]))
    events = (
        pcap_events("port_scan") + pcap_events("beaconing") + pcap_events("dns_suspicious")
        + connection(2000, "198.51.100.66", 4444, 51000, payload=800)
    )  # fmt: skip
    events.sort(key=lambda e: e.ts)

    alerts = run(events, engine)

    assert {"port_scan", "beaconing", "suspicious_dns", "ioc_match", "confirmed_threat",
            "unexpected_destination"} <= rule_ids(alerts)  # fmt: skip
    for alert in alerts:
        for name in REQUIRED_FIELDS:
            assert getattr(alert, name) not in (None, "", {}), (alert.rule_id, name)
        assert 0 < alert.confidence <= 1
        assert alert.first_seen <= alert.last_seen
        assert "{" not in alert.description  # plantilla completamente rellenada


async def test_alerts_persist_and_deduplicate(db_url: str) -> None:
    engine = make_engine(db_url)
    sessionmaker = make_sessionmaker(engine)
    detector = build_engine(Settings(_env_file=None), iocs=IocSet([BEACON_IOC]))
    pipeline = Pipeline(detector=detector)
    await prepare_pipeline(pipeline, sessionmaker)

    await import_pcap(FIXTURES / "beaconing.pcap", [HOST], sessionmaker, pipeline)
    first = run(
        pcap_events("beaconing"), build_engine(Settings(_env_file=None), IocSet([BEACON_IOC]))
    )
    async with sessionmaker() as session, session.begin():
        await save_alerts(session, first)  # mismas alertas otra vez: se fusionan
    async with sessionmaker() as session:
        rows = (await session.scalars(select(Alert))).all()
    await engine.dispose()

    by_rule = {r.rule_id: r for r in rows}
    assert set(by_rule) == {"beaconing", "ioc_match", "confirmed_threat"}
    assert len(rows) == 3
    assert by_rule["beaconing"].count == 2
    assert by_rule["confirmed_threat"].classification == "malicious"
    assert by_rule["confirmed_threat"].evidence["ioc_source"] == "lista-pruebas"


@pytest.mark.parametrize("name", ["basic_mix"])
def test_full_engine_quiet_on_normal_traffic(name: str) -> None:
    engine = build_engine(Settings(_env_file=None), iocs=IocSet())
    assert run(pcap_events(name), engine) == []
