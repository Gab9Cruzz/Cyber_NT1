"""Configuración de logging común para agente, worker y API."""

import io
import logging
import sys

LOG_FORMAT = "%(asctime)s %(levelname)s [%(name)s] %(message)s"


def configure_logging(level: str) -> None:
    """Configura el logger raíz con un formato uniforme para todos los procesos.

    En Windows, cuando stderr se redirige a un archivo o tubería, Python usa la página de
    códigos local (cp1252) y los acentos se corrompen; se fuerza UTF-8 para que los logs sean
    legibles por cualquier herramienta.
    """
    if isinstance(sys.stderr, io.TextIOWrapper):
        sys.stderr.reconfigure(encoding="utf-8", errors="backslashreplace")
    logging.basicConfig(level=level, format=LOG_FORMAT, force=True)
