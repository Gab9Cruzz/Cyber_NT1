"""Modelo de alerta del motor de detección (antes de persistirse)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Classification = Literal["normal", "suspicious", "malicious"]
Severity = Literal["low", "medium", "high", "critical"]

CLASSIFICATION_LABELS: dict[str, str] = {
    "normal": "Normal",
    "suspicious": "Sospechoso",
    "malicious": "Malicioso confirmado",
}


@dataclass(slots=True)
class AlertCandidate:
    """Una alerta con todo lo que exige el producto: qué, cuándo, quién, por qué y confianza."""

    rule_id: str
    title: str
    behavior: str  # comportamiento que la disparó
    first_seen: float
    last_seen: float
    confidence: float  # 0..1
    severity: Severity
    classification: Classification
    dedup_key: str
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    device_mac: str | None = None
    domain: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    description: str = ""  # qué ocurrió (lenguaje natural, generado desde la evidencia)
    reason: str = ""  # por qué es sospechosa
    count: int = 1


def severity_for(confidence: float, base: Severity = "medium") -> Severity:
    order: list[Severity] = ["low", "medium", "high", "critical"]
    index = order.index(base)
    if confidence >= 0.85:
        index = min(index + 1, len(order) - 1)
    elif confidence < 0.5:
        index = max(index - 1, 0)
    return order[index]
