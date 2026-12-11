"""Explicaciones en lenguaje natural generadas desde la evidencia de cada alerta (D-09).

Son plantillas deterministas: no inventan nada que no esté en la evidencia y funcionan sin
conexión. Un LLM opcional (desactivado por defecto) solo puede reformularlas, nunca cambiar la
clasificación.
"""

from __future__ import annotations

from typing import Any

from app.detection.models import AlertCandidate


def human_bytes(value: float) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(value)
    for unit in units:
        if abs(size) < 1024 or unit == units[-1]:
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"  # pragma: no cover


def _target(alert: AlertCandidate) -> str:
    target = alert.dst_ip or "?"
    if alert.dst_port:
        target += f":{alert.dst_port}"
    if alert.domain:
        target += f" ({alert.domain})"
    return target


def _port_scan(a: AlertCandidate, e: dict[str, Any]) -> tuple[str, str]:
    return (
        f"El equipo {a.src_ip} intentó conectar con {e['distinct_ports']} puertos distintos "
        f"de {e['distinct_targets']} equipo(s) en {e['window_seconds']} s; "
        f"{e['failed']} intentos quedaron sin respuesta o fueron rechazados.",
        "Probar muchos puertos o equipos en poco tiempo es el patrón de un escaneo para "
        "descubrir servicios expuestos.",
    )


def _beaconing(a: AlertCandidate, e: dict[str, Any]) -> tuple[str, str]:
    return (
        f"El dispositivo {a.src_ip} se conectó {e['connections']} veces a {_target(a)} cada "
        f"{e['mean_interval']:.0f} s de media (variación del {e['cv'] * 100:.1f} %), "
        f"con {human_bytes(e['mean_bytes'])} por conexión.",
        "Conexiones a intervalos casi constantes hacia un mismo destino de Internet son típicas "
        "de malware que consulta a su servidor de control (beaconing). Algunas aplicaciones "
        "legítimas (actualizadores, telemetría) también lo hacen: revisa el destino.",
    )


def _volume(a: AlertCandidate, e: dict[str, Any]) -> tuple[str, str]:
    direction = "envió" if e.get("direction") == "outbound" else "recibió"
    return (
        f"El dispositivo {a.src_ip or a.device_mac} {direction} {human_bytes(e['bytes'])} en "
        f"{e['window_seconds']} s, frente a una media habitual de "
        f"{human_bytes(e['baseline_mean'])} ({e['zscore']:.1f} desviaciones por encima).",
        "Un volumen muy superior a su comportamiento habitual puede indicar una exfiltración de "
        "datos, aunque también una copia de seguridad o una descarga grande no prevista.",
    )


def _baseline(a: AlertCandidate, e: dict[str, Any]) -> tuple[str, str]:
    return (
        f"El dispositivo {a.device_mac} movió {human_bytes(e['hour_bytes'])} en la hora que "
        f"empieza a las {e['hour_start'][11:16]} UTC, cuando su volumen habitual en una hora "
        f"activa es de {human_bytes(e['baseline_mean'])} ({e['zscore']:.1f} desviaciones por "
        f"encima, línea base aprendida de {e['samples']} horas).",
        "Un consumo muy por encima de lo que este equipo suele hacer puede indicar una "
        "exfiltración de datos o un programa no deseado; también puede ser una actualización "
        "o copia de seguridad grande. Revisa sus conexiones de esa hora.",
    )


def _dns(a: AlertCandidate, e: dict[str, Any]) -> tuple[str, str]:
    return (
        f"El equipo {a.src_ip} hizo {e['queries']} consultas DNS a {e['unique_names']} "
        f"subdominios distintos de {a.domain}, con etiquetas de hasta {e['max_label']} "
        f"caracteres y entropía media {e['mean_entropy']:.2f}; {e['nxdomain']} fallaron "
        f"(NXDOMAIN).",
        "Nombres largos y aleatorios bajo un mismo dominio son la huella de los túneles DNS "
        "(sacar datos dentro de consultas) y de los algoritmos de generación de dominios (DGA).",
    )


def _ioc(a: AlertCandidate, e: dict[str, Any]) -> tuple[str, str]:
    return (
        f"Se detectó tráfico entre {a.src_ip} y {e['indicator']}, que figura en la lista de "
        f"indicadores «{e['ioc_source']}»: {e['ioc_description'] or 'sin descripción'}.",
        f"El indicador tiene una confianza de {e['ioc_confidence']:.0%}. Una coincidencia por sí "
        "sola no confirma una infección: puede ser una IP compartida o una entrada obsoleta.",
    )


def _new_device(a: AlertCandidate, e: dict[str, Any]) -> tuple[str, str]:
    name = f" llamado «{e['hostname']}»" if e.get("hostname") else ""
    ips = ", ".join(e.get("ips") or []) or "sin IP visible"
    return (
        f"Apareció un dispositivo nuevo en la red{name}: MAC {a.device_mac} "
        f"({e.get('vendor') or 'fabricante desconocido'}), IP {ips}.",
        "Un dispositivo que no se había visto antes puede ser legítimo (un invitado, un equipo "
        "nuevo) o un intruso: conviene identificarlo.",
    )


def _unexpected(a: AlertCandidate, e: dict[str, Any]) -> tuple[str, str]:
    dns = "" if e.get("resolved_by_dns") else ", sin una consulta DNS previa que lo explique"
    return (
        f"El dispositivo {a.src_ip} intercambió {human_bytes(e['bytes'])} con {_target(a)}, "
        f"un puerto poco habitual para salir a Internet{dns}.",
        "Las aplicaciones normales usan casi siempre puertos estándar (web, correo, DNS). Las "
        "conexiones directas a puertos raros son frecuentes en puertas traseras y herramientas "
        "de control remoto.",
    )


def _correlated(a: AlertCandidate, e: dict[str, Any]) -> tuple[str, str]:
    behaviors = ", ".join(e.get("behaviors", []))
    return (
        f"El equipo {a.src_ip} se comunica con {e['indicator']}, un indicador de amenaza de "
        f"alta confianza ({e['ioc_confidence']:.0%}, «{e['ioc_source']}»), y además muestra "
        f"comportamiento sospechoso hacia él: {behaviors}.",
        "Se clasifica como malicioso confirmado porque coinciden dos evidencias independientes: "
        "un indicador de amenaza conocido de alta confianza y un comportamiento anómalo (D-18).",
    )


_TEMPLATES = {
    "port_scan": _port_scan,
    "beaconing": _beaconing,
    "volume_anomaly": _volume,
    "suspicious_dns": _dns,
    "ioc_match": _ioc,
    "new_device": _new_device,
    "unexpected_destination": _unexpected,
    "confirmed_threat": _correlated,
    "baseline_anomaly": _baseline,
}


def explain(alert: AlertCandidate) -> AlertCandidate:
    """Rellena `description` y `reason` de la alerta a partir de su evidencia."""
    template = _TEMPLATES.get(alert.rule_id)
    if template is not None:
        alert.description, alert.reason = template(alert, alert.evidence)
    return alert
