"""Importar antes que Scapy: evita que avise por stderr de la falta de Npcap en cada proceso.

El agente comprueba explícitamente si hay soporte de captura y da un mensaje claro (ver
`sources.ensure_capture_available`); el worker solo lee pcaps y no necesita Npcap.
"""

import logging

for _name in ("scapy.runtime", "scapy.loading"):
    logging.getLogger(_name).setLevel(logging.ERROR)
