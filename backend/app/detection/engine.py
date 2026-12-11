"""Motor de detección: reparte eventos a las reglas, correlaciona y redacta las alertas.

Correlación (D-18): "Malicioso confirmado" solo cuando un IOC de alta confianza (>= 0.9)
coincide con un comportamiento sospechoso independiente (beaconing, destino inesperado, DNS
sospechoso o escaneo) del mismo equipo hacia el mismo indicador, en una ventana de 1 hora.
"""

from __future__ import annotations

import logging
from collections import deque
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analyzers.devices import DeviceState
from app.analyzers.flows import Flow
from app.core.config import Settings
from app.detection.iocs import IocSet
from app.detection.models import AlertCandidate
from app.detection.rules import (
    BeaconingRule,
    IocMatchRule,
    NewDeviceRule,
    PortScanRule,
    Rule,
    SuspiciousDnsRule,
    UnexpectedDestinationRule,
    VolumeAnomalyRule,
    base_domain,
)
from app.models.db import Device
from app.models.events import PacketEvent
from app.services.explain import explain

logger = logging.getLogger("netsentinel.detection")

CORRELATION_WINDOW = 3600.0
HIGH_CONFIDENCE_IOC = 0.9
CORROBORATING_RULES = frozenset(
    {"beaconing", "unexpected_destination", "suspicious_dns", "port_scan"}
)


class DetectionEngine:
    def __init__(self, rules: list[Rule]) -> None:
        self.rules = rules
        self._recent_iocs: deque[AlertCandidate] = deque(maxlen=1000)
        self._recent_behaviors: deque[AlertCandidate] = deque(maxlen=5000)
        self._confirmed: set[str] = set()

    def rule(self, rule_id: str) -> Rule | None:
        return next((r for r in self.rules if r.rule_id == rule_id), None)

    def on_event(self, event: PacketEvent, flow: Flow | None) -> None:
        for rule in self.rules:
            rule.on_event(event, flow)

    def on_flow_closed(self, flow: Flow) -> None:
        for rule in self.rules:
            rule.on_flow_closed(flow)

    def on_new_device(self, device: DeviceState) -> None:
        for rule in self.rules:
            rule.on_new_device(device, device.first_seen)

    async def load_state(self, session: AsyncSession) -> None:
        """Dispositivos ya conocidos en la base de datos: no son "nuevos" tras reiniciar."""
        new_device = self.rule("new_device")
        if isinstance(new_device, NewDeviceRule):
            macs = (await session.scalars(select(Device.mac))).all()
            new_device.known.update(macs)
            if macs:
                new_device.started = 0.0  # el aprendizaje ya se hizo en ejecuciones anteriores

    @staticmethod
    def _matches(ioc: AlertCandidate, behavior: AlertCandidate) -> bool:
        if abs(behavior.last_seen - ioc.last_seen) > CORRELATION_WINDOW:
            return False
        if behavior.src_ip != ioc.src_ip and behavior.dst_ip != ioc.src_ip:
            return False
        indicator = ioc.evidence.get("indicator")
        if behavior.dst_ip is not None and behavior.dst_ip in (indicator, ioc.dst_ip):
            return True
        if ioc.domain and behavior.domain:
            return base_domain(ioc.domain) == base_domain(behavior.domain)
        return False

    def _correlate(self, now: float) -> list[AlertCandidate]:
        confirmed: list[AlertCandidate] = []
        for ioc in self._recent_iocs:
            if ioc.evidence.get("ioc_confidence", 0) < HIGH_CONFIDENCE_IOC:
                continue
            key = f"confirmed:{ioc.src_ip}:{ioc.evidence.get('indicator')}"
            if key in self._confirmed:
                continue
            behaviors = [b for b in self._recent_behaviors if self._matches(ioc, b)]
            if not behaviors:
                continue
            self._confirmed.add(key)
            best = max(behaviors, key=lambda b: b.confidence)
            confidence = round(min(1 - (1 - ioc.confidence) * (1 - best.confidence), 0.99), 2)
            confirmed.append(
                AlertCandidate(
                    rule_id="confirmed_threat",
                    title=f"Amenaza confirmada: {ioc.src_ip} <-> {ioc.evidence.get('indicator')}",
                    behavior="IOC de alta confianza corroborado por comportamiento anómalo",
                    first_seen=min([ioc.first_seen, *(b.first_seen for b in behaviors)]),
                    last_seen=max([ioc.last_seen, *(b.last_seen for b in behaviors)]),
                    confidence=confidence,
                    severity="critical",
                    classification="malicious",
                    dedup_key=key,
                    src_ip=ioc.src_ip,
                    dst_ip=ioc.dst_ip,
                    dst_port=best.dst_port or ioc.dst_port,
                    device_mac=ioc.device_mac or best.device_mac,
                    domain=ioc.domain or best.domain,
                    evidence={
                        **ioc.evidence,
                        "behaviors": sorted({b.behavior for b in behaviors}),
                        "corroborating_alerts": [b.dedup_key for b in behaviors],
                        "behavior_confidence": best.confidence,
                    },
                )
            )
        return confirmed

    def collect(self, now: float) -> list[Any]:
        volume = self.rule("volume_anomaly")
        if isinstance(volume, VolumeAnomalyRule):
            volume.flush(now)
        alerts: list[AlertCandidate] = []
        for rule in self.rules:
            alerts.extend(rule.drain())
        for alert in alerts:
            if alert.rule_id == "ioc_match":
                self._recent_iocs.append(alert)
            elif alert.rule_id in CORROBORATING_RULES:
                self._recent_behaviors.append(alert)
        alerts.extend(self._correlate(now))
        return [explain(a) for a in alerts]


def build_engine(settings: Settings, iocs: IocSet | None = None) -> DetectionEngine:
    ioc_set = iocs if iocs is not None else IocSet.load(settings.config_dir / "iocs.json")
    return DetectionEngine(
        [
            PortScanRule(),
            BeaconingRule(),
            VolumeAnomalyRule(),
            SuspiciousDnsRule(),
            IocMatchRule(ioc_set),
            NewDeviceRule(),
            UnexpectedDestinationRule(),
        ]
    )
