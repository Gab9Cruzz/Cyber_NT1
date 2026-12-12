"""Reglas de detección: una por comportamiento (Fase 5).

Cada regla observa eventos, flujos cerrados o dispositivos nuevos y deja alertas en
`pending`. Ninguna clasifica como maliciosa una conexión solo por su IP o puerto: como máximo
"sospechoso". La confirmación ("malicioso") la hace el motor al correlacionar (D-18).
Los umbrales son parámetros del constructor para poder ajustarlos y probarlos.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from itertools import pairwise

from app.analyzers.classify import is_lan_host_address
from app.analyzers.devices import DeviceState
from app.analyzers.flows import Flow
from app.detection.iocs import Ioc, IocSet
from app.detection.models import AlertCandidate, severity_for
from app.models.events import PacketEvent

BENIGN_PERIODIC_SERVICES = frozenset({"DNS", "NTP", "mDNS", "SSDP", "DHCP", "LLMNR", "NetBIOS"})
COMMON_OUTBOUND_PORTS = frozenset(
    {20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 1194, 3478, 5228,
     8080, 8443, 51820}
)  # fmt: skip


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def base_domain(name: str) -> str:
    """Dominio registrable aproximado (dos últimas etiquetas; sin lista de sufijos públicos)."""
    labels = name.strip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else name


class Rule:
    rule_id = "rule"

    def __init__(self) -> None:
        self.pending: list[AlertCandidate] = []
        self._cooldown: dict[str, float] = {}

    def emit(self, alert: AlertCandidate, cooldown: float = 600.0) -> None:
        """Encola la alerta salvo que la misma (`dedup_key`) se haya emitido hace poco."""
        last = self._cooldown.get(alert.dedup_key)
        if last is not None and alert.last_seen - last < cooldown:
            return
        self._cooldown[alert.dedup_key] = alert.last_seen
        self.pending.append(alert)

    def on_event(self, event: PacketEvent, flow: Flow | None) -> None:
        """Observa un paquete."""

    def on_flow_closed(self, flow: Flow) -> None:
        """Observa un flujo terminado."""

    def on_new_device(self, device: DeviceState, now: float) -> None:
        """Observa un dispositivo visto por primera vez."""

    def drain(self) -> list[AlertCandidate]:
        alerts, self.pending = self.pending, []
        return alerts


@dataclass(slots=True)
class _ScanWindow:
    """Sondeos de un origen en la ventana, con contadores incrementales.

    Recalcular los conjuntos de puertos y equipos sobre toda la ventana en cada paquete es
    O(ventana) por paquete: durante un escaneo real (miles de sondeos) dispara la CPU del worker.
    Aquí cada sondeo suma al entrar y resta al salir, y `hot_*` dice en O(1) si algún destino o
    puerto supera el umbral.
    """

    probes: deque[tuple[float, str, int, bool]] = field(default_factory=deque)
    ports_by_target: dict[str, Counter[int]] = field(default_factory=dict)
    hosts_by_port: dict[int, Counter[str]] = field(default_factory=dict)
    hot_targets: set[str] = field(default_factory=set)
    hot_ports: set[int] = field(default_factory=set)

    def add(self, ts: float, ip: str, port: int, lan: bool, min_ports: int, min_hosts: int) -> None:
        self.probes.append((ts, ip, port, lan))
        ports = self.ports_by_target.setdefault(ip, Counter())
        ports[port] += 1
        if len(ports) >= min_ports:
            self.hot_targets.add(ip)
        if lan:
            hosts = self.hosts_by_port.setdefault(port, Counter())
            hosts[ip] += 1
            if len(hosts) >= min_hosts:
                self.hot_ports.add(port)

    def evict_before(self, limit: float, min_ports: int, min_hosts: int) -> None:
        while self.probes and self.probes[0][0] < limit:
            _, ip, port, lan = self.probes.popleft()
            ports = self.ports_by_target[ip]
            ports[port] -= 1
            if not ports[port]:
                del ports[port]
                if len(ports) < min_ports:
                    self.hot_targets.discard(ip)
                if not ports:
                    del self.ports_by_target[ip]
            if lan:
                hosts = self.hosts_by_port[port]
                hosts[ip] -= 1
                if not hosts[ip]:
                    del hosts[ip]
                    if len(hosts) < min_hosts:
                        self.hot_ports.discard(port)
                    if not hosts:
                        del self.hosts_by_port[port]


class PortScanRule(Rule):
    """Muchos puertos (o equipos) distintos probados por un origen en una ventana corta."""

    rule_id = "port_scan"

    def __init__(self, window: float = 60.0, min_ports: int = 20, min_hosts: int = 20) -> None:
        super().__init__()
        self.window = window
        self.min_ports = min_ports
        self.min_hosts = min_hosts
        self._scans: dict[str, _ScanWindow] = defaultdict(_ScanWindow)
        self._failed: dict[str, deque[float]] = defaultdict(deque)

    def on_event(self, event: PacketEvent, flow: Flow | None) -> None:
        if event.src_ip is None or event.dst_ip is None:
            return
        # Respuestas de rechazo (RST) o de puerto UDP cerrado cuentan como intentos fallidos.
        if event.tcp_flags is not None and "R" in event.tcp_flags:
            self._failed[event.dst_ip].append(event.ts)
            return
        is_probe = (event.tcp_flags == "S") or (
            event.protocol == "UDP" and flow is not None and flow.packets == 1
        )
        if not is_probe or event.dst_port is None:
            return
        scan = self._scans[event.src_ip]
        # Horizontal solo cuenta equipos de la LAN (abrir conexiones a muchas IP de Internet en
        # el 443 es navegar, no escanear).
        lan = is_lan_host_address(event.dst_ip)
        scan.add(event.ts, event.dst_ip, event.dst_port, lan, self.min_ports, self.min_hosts)
        scan.evict_before(event.ts - self.window, self.min_ports, self.min_hosts)
        failed = self._failed[event.src_ip]
        while failed and failed[0] < event.ts - self.window:
            failed.popleft()
        if not (scan.hot_targets or scan.hot_ports):
            return
        dedup_key = f"port_scan:{event.src_ip}"
        last = self._cooldown.get(dedup_key)
        if last is not None and event.ts - last < self.window * 5:
            return  # en enfriamiento: emit() la descartaría; no se calcula la evidencia
        self._emit_scan(event, event.src_ip, scan, failed, dedup_key)

    def _emit_scan(
        self,
        event: PacketEvent,
        src_ip: str,
        scan: _ScanWindow,
        failed: deque[float],
        dedup_key: str,
    ) -> None:
        probes = scan.probes
        distinct_ports = max(len(p) for p in scan.ports_by_target.values())
        distinct_hosts = max((len(h) for h in scan.hosts_by_port.values()), default=0)
        kind = "vertical" if distinct_ports >= self.min_ports else "horizontal"
        failed_ratio = min(len(failed) / max(len(probes), 1), 1.0)
        size = max(distinct_ports / self.min_ports, distinct_hosts / self.min_hosts)
        confidence = round(min(0.5 + 0.1 * math.log2(size) + 0.3 * failed_ratio, 0.95), 2)
        top_target = Counter(ip for _, ip, _, _ in probes).most_common(1)[0][0]
        sample_ports = sorted({port for ports in scan.ports_by_target.values() for port in ports})
        self.emit(
            AlertCandidate(
                rule_id=self.rule_id,
                title=f"Escaneo de puertos ({kind}) desde {src_ip}",
                behavior="Muchos intentos de conexión a puertos o equipos distintos",
                first_seen=probes[0][0],
                last_seen=event.ts,
                confidence=confidence,
                severity=severity_for(confidence, "medium"),
                classification="suspicious",
                dedup_key=dedup_key,
                src_ip=src_ip,
                dst_ip=top_target,
                device_mac=event.src_mac if is_lan_host_address(src_ip) else None,
                evidence={
                    "kind": kind,
                    "distinct_ports": distinct_ports,
                    "distinct_targets": len(scan.ports_by_target),
                    "max_hosts_same_port": distinct_hosts,
                    "probes": len(probes),
                    "failed": len(failed),
                    "window_seconds": int(self.window),
                    "sample_ports": sample_ports[:25],
                },
            ),
            cooldown=self.window * 5,
        )


class BeaconingRule(Rule):
    """Conexiones periódicas (intervalo casi constante) a un mismo destino de Internet."""

    rule_id = "beaconing"

    def __init__(
        self, min_connections: int = 8, max_cv: float = 0.1, min_interval: float = 10.0
    ) -> None:
        super().__init__()
        self.min_connections = min_connections
        self.max_cv = max_cv
        self.min_interval = min_interval
        self._starts: dict[tuple[str, str, int], deque[tuple[float, int]]] = defaultdict(
            lambda: deque(maxlen=64)
        )

    def on_flow_closed(self, flow: Flow) -> None:
        if (
            flow.scope != "internet"
            or flow.direction != "outbound"
            or flow.service in BENIGN_PERIODIC_SERVICES
        ):
            return
        key = (flow.src_ip, flow.dst_ip, flow.dst_port)
        starts = self._starts[key]
        starts.append((flow.first_seen, flow.bytes))
        if len(starts) < self.min_connections:
            return
        times = sorted(t for t, _ in starts)
        intervals = [b - a for a, b in pairwise(times)]
        mean = statistics.fmean(intervals)
        if mean < self.min_interval:
            return
        cv = statistics.pstdev(intervals) / mean
        if cv > self.max_cv:
            return
        confidence = round(
            min(0.55 + 0.25 * (1 - cv / self.max_cv) + 0.02 * (len(times) - self.min_connections),
                0.9),
            2,
        )  # fmt: skip
        self.emit(
            AlertCandidate(
                rule_id=self.rule_id,
                title=f"Posible beaconing de {flow.src_ip} hacia {flow.dst_ip}:{flow.dst_port}",
                behavior="Conexiones periódicas con intervalo casi constante",
                first_seen=times[0],
                last_seen=flow.last_seen,
                confidence=confidence,
                severity=severity_for(confidence, "medium"),
                classification="suspicious",
                dedup_key=f"beaconing:{flow.src_ip}:{flow.dst_ip}:{flow.dst_port}",
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                dst_port=flow.dst_port,
                device_mac=flow.src_mac,
                domain=flow.domain,
                evidence={
                    "connections": len(times),
                    "mean_interval": round(mean, 2),
                    "stdev_interval": round(statistics.pstdev(intervals), 2),
                    "cv": round(cv, 4),
                    "mean_bytes": round(statistics.fmean(b for _, b in starts), 1),
                    "service": flow.service,
                },
            ),
            cooldown=3600.0,
        )


_SENTIDO = {"outbound": "de subida", "inbound": "de bajada"}


class VolumeAnomalyRule(Rule):
    """Volumen por dispositivo y ventana muy por encima de su historial reciente."""

    rule_id = "volume_anomaly"

    def __init__(
        self,
        window: float = 60.0,
        history: int = 60,
        min_history: int = 10,
        zscore: float = 4.0,
        min_bytes: int = 5 * 1024 * 1024,
    ) -> None:
        super().__init__()
        self.window = window
        self.min_history = min_history
        self.zscore = zscore
        self.min_bytes = min_bytes
        self._current: dict[tuple[str, str], list[float]] = {}
        self._history: dict[tuple[str, str], deque[int]] = defaultdict(
            lambda: deque(maxlen=history)
        )
        self._macs: dict[str, str | None] = {}

    def on_event(self, event: PacketEvent, flow: Flow | None) -> None:
        if event.direction == "outbound":
            ip, mac = event.src_ip, event.src_mac
        elif event.direction == "inbound":
            ip, mac = event.dst_ip, event.dst_mac
        else:
            return
        if ip is None:
            return
        key = (ip, event.direction)
        self._macs[ip] = mac
        window_start = event.ts - event.ts % self.window
        current = self._current.get(key)
        if current is None or current[0] != window_start:
            if current is not None:
                self._close(key, current, int(current[1]))
                # Ventanas vacías intermedias también son historial (consumo cero).
                gap = int((window_start - current[0]) // self.window) - 1
                for _ in range(min(gap, self._history[key].maxlen or 0)):
                    self._history[key].append(0)
            current = [window_start, 0.0]
            self._current[key] = current
        current[1] += event.length

    def _close(self, key: tuple[str, str], window: list[float], size: int) -> None:
        history = self._history[key]
        if len(history) >= self.min_history and size >= self.min_bytes:
            mean = statistics.fmean(history)
            stdev = statistics.pstdev(history) or max(mean * 0.1, 1.0)
            z = (size - mean) / stdev
            if z >= self.zscore:
                confidence = round(min(0.5 + 0.05 * (z - self.zscore), 0.85), 2)
                ip, direction = key
                self.emit(
                    AlertCandidate(
                        rule_id=self.rule_id,
                        title=f"Volumen anómalo {_SENTIDO[direction]} en {ip}",
                        behavior="Volumen de tráfico muy superior al habitual del dispositivo",
                        first_seen=window[0],
                        last_seen=window[0] + self.window,
                        confidence=confidence,
                        severity=severity_for(confidence, "medium"),
                        classification="suspicious",
                        dedup_key=f"volume:{ip}:{direction}",
                        src_ip=ip,
                        device_mac=self._macs.get(ip),
                        evidence={
                            "bytes": size,
                            "window_seconds": int(self.window),
                            "baseline_mean": round(mean, 1),
                            "baseline_stdev": round(stdev, 1),
                            "zscore": round(z, 2),
                            "history_windows": len(history),
                            "direction": direction,
                        },
                    ),
                    cooldown=self.window * 10,
                )
        history.append(size)

    def flush(self, now: float) -> None:
        """Cierra las ventanas ya terminadas (sin esperar al siguiente paquete)."""
        for key, current in list(self._current.items()):
            if now >= current[0] + self.window:
                self._close(key, current, int(current[1]))
                del self._current[key]


@dataclass(slots=True)
class _DnsStats:
    first: float
    last: float = 0.0
    queries: int = 0
    names: set[str] = field(default_factory=set)
    nxdomain: int = 0
    entropies: list[float] = field(default_factory=list)
    max_label: int = 0
    txt: int = 0
    src_mac: str | None = None


class SuspiciousDnsRule(Rule):
    """Subdominios largos/aleatorios y NXDOMAIN masivos bajo un mismo dominio (túnel o DGA)."""

    rule_id = "suspicious_dns"

    def __init__(
        self,
        window: float = 300.0,
        min_unique: int = 15,
        min_label: int = 30,
        min_entropy: float = 3.5,
    ) -> None:
        super().__init__()
        self.window = window
        self.min_unique = min_unique
        self.min_label = min_label
        self.min_entropy = min_entropy
        self._stats: dict[tuple[str, str], _DnsStats] = {}

    def on_event(self, event: PacketEvent, flow: Flow | None) -> None:
        if not event.dns_query or event.src_ip is None or event.dst_port == 5353:
            return
        client = event.dst_ip if event.dns_response else event.src_ip
        if client is None:
            return
        domain = base_domain(event.dns_query)
        key = (client, domain)
        stats = self._stats.get(key)
        if stats is None or event.ts - stats.first > self.window:
            stats = _DnsStats(first=event.ts)
            self._stats[key] = stats
        stats.last = event.ts
        if event.dns_response:
            if event.dns_rcode == 3:
                stats.nxdomain += 1
            return
        stats.src_mac = event.src_mac
        stats.queries += 1
        if event.dns_qtype == 16:
            stats.txt += 1
        sub = event.dns_query[: -len(domain)].strip(".")
        longest = max((len(label) for label in sub.split(".")), default=0)
        stats.max_label = max(stats.max_label, longest)
        if sub and event.dns_query not in stats.names:
            stats.names.add(event.dns_query)
            stats.entropies.append(shannon_entropy(sub.replace(".", "")))
        mean_entropy = statistics.fmean(stats.entropies) if stats.entropies else 0.0
        if (
            len(stats.names) < self.min_unique
            or stats.max_label < self.min_label
            or mean_entropy < self.min_entropy
        ):
            return
        confidence = round(
            min(0.55 + 0.1 * (stats.nxdomain / max(stats.queries, 1)) + 0.1 * (stats.txt > 0)
                + 0.05 * math.log2(len(stats.names) / self.min_unique + 1), 0.9),
            2,
        )  # fmt: skip
        self.emit(
            AlertCandidate(
                rule_id=self.rule_id,
                title=f"DNS sospechoso hacia {domain} desde {client}",
                behavior="Consultas DNS a muchos subdominios largos y aleatorios",
                first_seen=stats.first,
                last_seen=stats.last,
                confidence=confidence,
                severity=severity_for(confidence, "medium"),
                classification="suspicious",
                dedup_key=f"dns:{client}:{domain}",
                src_ip=client,
                dst_ip=event.dst_ip,
                device_mac=stats.src_mac,
                domain=domain,
                evidence={
                    "queries": stats.queries,
                    "unique_names": len(stats.names),
                    "nxdomain": stats.nxdomain,
                    "txt_queries": stats.txt,
                    "max_label": stats.max_label,
                    "mean_entropy": round(mean_entropy, 2),
                    "sample_names": sorted(stats.names)[:5],
                },
            ),
            cooldown=self.window,
        )


class IocMatchRule(Rule):
    """Tráfico con una IP o dominio de la lista de IOC. Como máximo "sospechoso"."""

    rule_id = "ioc_match"

    def __init__(self, iocs: IocSet) -> None:
        super().__init__()
        self.iocs = iocs

    def _alert(self, event: PacketEvent, ioc: Ioc, matched: str) -> None:
        # Un dominio IOC cubre sus subdominios: se agrupa por la entrada del IOC, no por el
        # nombre consultado (si no, un túnel DNS generaría una alerta por consulta).
        indicator = ioc.value if ioc.type == "domain" else matched
        local_is_src = event.direction != "inbound"
        local_ip = event.src_ip if local_is_src else event.dst_ip
        remote_ip = event.dst_ip if local_is_src else event.src_ip
        confidence = round(min(ioc.confidence, 0.8), 2)  # sin comportamiento no hay certeza
        self.emit(
            AlertCandidate(
                rule_id=self.rule_id,
                title=f"Comunicación con indicador de amenaza {indicator}",
                behavior="Tráfico con una IP o dominio de la lista de IOC",
                first_seen=event.ts,
                last_seen=event.ts,
                confidence=confidence,
                severity=severity_for(confidence, "medium"),
                classification="suspicious",
                dedup_key=f"ioc:{local_ip}:{ioc.type}:{ioc.value}",
                src_ip=local_ip,
                dst_ip=remote_ip,
                dst_port=event.dst_port if local_is_src else event.src_port,
                device_mac=event.src_mac if local_is_src else event.dst_mac,
                domain=indicator if ioc.type == "domain" else None,
                evidence={
                    "indicator": indicator,
                    "matched": matched,
                    "ioc_type": ioc.type,
                    "ioc_value": ioc.value,
                    "ioc_confidence": ioc.confidence,
                    "ioc_source": ioc.source,
                    "ioc_description": ioc.description,
                },
            ),
            cooldown=3600.0,
        )

    def on_event(self, event: PacketEvent, flow: Flow | None) -> None:
        if not len(self.iocs):
            return
        for ip in (event.dst_ip, event.src_ip):
            ioc = self.iocs.match_ip(ip)
            if ioc is not None and ip is not None:
                self._alert(event, ioc, ip)
                return
        for name in (event.dns_query, event.sni, event.http_host):
            ioc = self.iocs.match_domain(name)
            if ioc is not None and name is not None:
                self._alert(event, ioc, name)
                return


class NewDeviceRule(Rule):
    """Un dispositivo nunca visto aparece después del periodo de aprendizaje."""

    rule_id = "new_device"

    def __init__(self, learning_seconds: float = 600.0) -> None:
        super().__init__()
        self.learning_seconds = learning_seconds
        self.started: float | None = None
        self.known: set[str] = set()

    def on_event(self, event: PacketEvent, flow: Flow | None) -> None:
        if self.started is None:
            self.started = event.ts

    def on_new_device(self, device: DeviceState, now: float) -> None:
        if device.mac in self.known:
            return
        self.known.add(device.mac)
        if self.started is None or device.first_seen - self.started < self.learning_seconds:
            return  # aún aprendiendo qué dispositivos son los habituales
        if device.is_local_host:
            return
        self.emit(
            AlertCandidate(
                rule_id=self.rule_id,
                title=f"Nuevo dispositivo en la red: {device.hostname or device.mac}",
                behavior="Dispositivo no visto anteriormente",
                first_seen=device.first_seen,
                last_seen=device.last_seen,
                confidence=0.5,
                severity="low",
                classification="suspicious",
                dedup_key=f"new_device:{device.mac}",
                src_ip=min(device.ips) if device.ips else None,
                device_mac=device.mac,
                evidence={
                    "mac": device.mac,
                    "vendor": device.vendor,
                    "hostname": device.hostname,
                    "ips": sorted(device.ips),
                },
            ),
            cooldown=math.inf,
        )


class UnexpectedDestinationRule(Rule):
    """Conexión saliente a Internet, con datos, hacia un puerto poco habitual."""

    rule_id = "unexpected_destination"

    def __init__(self, min_bytes: int = 1024, allowed_ports: frozenset[int] | None = None) -> None:
        super().__init__()
        self.min_bytes = min_bytes
        self.allowed_ports = allowed_ports or COMMON_OUTBOUND_PORTS
        self._resolved: set[str] = set()

    def on_event(self, event: PacketEvent, flow: Flow | None) -> None:
        if event.dns_response and event.dns_answers:
            self._resolved.update(event.dns_answers)

    def on_flow_closed(self, flow: Flow) -> None:
        if (
            flow.scope != "internet"
            or flow.direction != "outbound"
            or flow.protocol not in ("TCP", "UDP")
            or flow.dst_port in self.allowed_ports
            or flow.dst_port >= 49152  # puertos efímeros: suelen ser P2P/VoIP, no destinos
            or flow.bytes < self.min_bytes
            or flow.packets_in == 0
        ):
            return
        resolved = flow.dst_ip in self._resolved or flow.domain is not None
        confidence = 0.45 if resolved else 0.6
        self.emit(
            AlertCandidate(
                rule_id=self.rule_id,
                title=f"Destino inesperado: {flow.dst_ip}:{flow.dst_port} desde {flow.src_ip}",
                behavior="Conexión saliente a un puerto poco habitual",
                first_seen=flow.first_seen,
                last_seen=flow.last_seen,
                confidence=confidence,
                severity=severity_for(confidence, "low"),
                classification="suspicious",
                dedup_key=f"unexpected:{flow.src_ip}:{flow.dst_ip}:{flow.dst_port}",
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                dst_port=flow.dst_port,
                device_mac=flow.src_mac,
                domain=flow.domain,
                evidence={
                    "bytes": flow.bytes,
                    "packets": flow.packets,
                    "service": flow.service,
                    "resolved_by_dns": resolved,
                    "duration": round(flow.duration, 2),
                },
            ),
            cooldown=3600.0,
        )
