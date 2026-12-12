"""Catálogo de reglas de detección (para la API y el dashboard)."""

from __future__ import annotations

RULES: list[dict[str, str]] = [
    {
        "id": "port_scan",
        "name": "Escaneo de puertos",
        "description": "Un origen prueba muchos puertos de un equipo, o un mismo puerto en "
        "muchos equipos de la LAN, en menos de un minuto.",
    },
    {
        "id": "beaconing",
        "name": "Conexiones repetitivas (beaconing)",
        "description": "Conexiones a un mismo destino de Internet con intervalo casi constante "
        "(variación < 10 %, al menos 8 conexiones).",
    },
    {
        "id": "volume_anomaly",
        "name": "Volumen anómalo",
        "description": "Un dispositivo sube o baja en un minuto mucho más que su media reciente "
        "(z-score >= 4 y al menos 5 MB).",
    },
    {
        "id": "suspicious_dns",
        "name": "DNS sospechoso",
        "description": "Muchos subdominios largos y aleatorios bajo un mismo dominio: túneles "
        "DNS o dominios generados (DGA).",
    },
    {
        "id": "ioc_match",
        "name": "Indicador de amenaza conocido",
        "description": "Tráfico con una IP, red o dominio de la lista de IOC (config/iocs.json). "
        "Por sí solo nunca es 'Malicioso confirmado'.",
    },
    {
        "id": "new_device",
        "name": "Dispositivo nuevo",
        "description": "Aparece una MAC no vista antes, pasado el periodo de aprendizaje.",
    },
    {
        "id": "unexpected_destination",
        "name": "Destino inesperado",
        "description": "Conexión saliente a Internet, con intercambio de datos, hacia un puerto "
        "poco habitual.",
    },
    {
        "id": "confirmed_threat",
        "name": "Amenaza confirmada (correlación)",
        "description": "IOC de alta confianza (>= 90 %) más un comportamiento sospechoso "
        "independiente hacia el mismo indicador en menos de 1 hora (D-18).",
    },
    {
        "id": "baseline_anomaly",
        "name": "Desviación de la línea base",
        "description": "Un dispositivo mueve en una hora mucho más que su línea base aprendida "
        "(media móvil de sus horas activas; z-score >= 4 y al menos 10 MB).",
    },
]
