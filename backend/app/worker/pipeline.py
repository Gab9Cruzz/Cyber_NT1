"""Procesamiento en memoria de eventos: flujos, dispositivos, estadísticas y detección.

No depende de Redis ni de la base de datos: el runner le entrega eventos y persiste lo que
devuelve `drain()`. Así se prueba con pcaps sin infraestructura.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.analytics.aggregator import StatRow, TrafficAggregator
from app.analyzers.devices import DeviceInventory, DeviceState, is_unicast_mac
from app.analyzers.flows import Flow, FlowTable
from app.models.events import PacketEvent


class Detector(Protocol):
    """Interfaz del motor de detección (Fase 5)."""

    def on_event(self, event: PacketEvent, flow: Flow | None) -> None: ...
    def on_flow_closed(self, flow: Flow) -> None: ...
    def on_new_device(self, device: DeviceState) -> None: ...
    def collect(self, now: float) -> list[Any]: ...


@dataclass(slots=True)
class LiveMetrics:
    """Métricas del intervalo desde el último drain, para el WebSocket en vivo."""

    ts: float
    window: float
    packets: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    bytes_other: int = 0
    active_flows: int = 0
    devices: int = 0
    protocols: dict[str, int] = field(default_factory=dict)
    top_connections: list[dict[str, Any]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        window = self.window or 1.0
        return {
            "ts": self.ts,
            "window": self.window,
            "packets": self.packets,
            "bytes_in": self.bytes_in,
            "bytes_out": self.bytes_out,
            "bytes_other": self.bytes_other,
            "bps_in": round(self.bytes_in * 8 / window, 1),
            "bps_out": round(self.bytes_out * 8 / window, 1),
            "active_flows": self.active_flows,
            "devices": self.devices,
            "protocols": self.protocols,
            "top_connections": self.top_connections,
        }


@dataclass(slots=True)
class PipelineOutput:
    devices: list[DeviceState]
    new_devices: list[str]
    flows: list[Flow]
    stats: list[StatRow]
    alerts: list[Any]
    live: LiveMetrics


def flow_device_mac(flow: Flow) -> str | None:
    """MAC del dispositivo de la LAN al que se atribuye un flujo."""
    if flow.direction == "inbound":
        return flow.dst_mac if is_unicast_mac(flow.dst_mac) else None
    return flow.src_mac if is_unicast_mac(flow.src_mac) else None


class Pipeline:
    def __init__(self, detector: Detector | None = None) -> None:
        self.flows = FlowTable()
        self.devices = DeviceInventory()
        self.stats = TrafficAggregator()
        self.detector = detector
        self.last_ts = 0.0
        self.processed = 0
        self._closed: list[Flow] = []
        self._window_start: float | None = None
        self._window = Counter[str]()
        self._window_protocols = Counter[str]()

    def process(self, event: PacketEvent) -> None:
        self.processed += 1
        self.last_ts = max(self.last_ts, event.ts)
        if self._window_start is None:
            self._window_start = event.ts
        flow, closed = self.flows.update(event)
        self._closed.extend(closed)
        self.devices.observe(event)
        self.stats.add(event, flow)

        self._window["packets"] += 1
        self._window[f"bytes_{event.direction}"] += event.length
        self._window_protocols[event.protocol] += event.length

        if self.detector is not None:
            for done in closed:
                self.detector.on_flow_closed(done)
            self.detector.on_event(event, flow)

    def drain(self, now: float | None = None, *, force: bool = False) -> PipelineOutput:
        """Cierra los flujos caducados y devuelve todo lo pendiente de persistir."""
        current = now if now is not None else self.last_ts
        expired = self.flows.expire(current, force=force)
        closed = self._closed + expired  # los de `_closed` ya se notificaron en process()
        self._closed = []
        devices, new = self.devices.drain()
        alerts: list[Any] = []
        if self.detector is not None:
            for flow in expired:
                self.detector.on_flow_closed(flow)
            for mac in new:
                self.detector.on_new_device(self.devices.devices[mac])
            alerts = self.detector.collect(current)

        start = self._window_start if self._window_start is not None else current
        live = LiveMetrics(
            ts=current,
            window=max(current - start, 0.0),
            packets=self._window["packets"],
            bytes_in=self._window["bytes_inbound"],
            bytes_out=self._window["bytes_outbound"],
            bytes_other=self._window["bytes_other"],
            active_flows=len(self.flows),
            devices=len(self.devices.devices),
            protocols=dict(self._window_protocols.most_common(8)),
            top_connections=[
                {
                    "src_ip": f.src_ip,
                    "dst_ip": f.dst_ip,
                    "dst_port": f.dst_port,
                    "protocol": f.protocol,
                    "service": f.service,
                    "domain": f.domain,
                    "bytes": f.bytes,
                    "direction": f.direction,
                    "scope": f.scope,
                }
                for f in sorted(self.flows.flows.values(), key=lambda f: f.bytes, reverse=True)[:10]
            ],
        )
        self._window_start = current
        self._window.clear()
        self._window_protocols.clear()
        return PipelineOutput(
            devices=devices,
            new_devices=new,
            flows=closed,
            stats=self.stats.drain(),
            alerts=alerts,
            live=live,
        )
