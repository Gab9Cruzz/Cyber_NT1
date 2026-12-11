"""Punto de entrada: `python -m app.capture`."""

import argparse
import logging
import sys
from collections.abc import Sequence

from app import __version__
from app.core.config import get_settings
from app.core.logging import configure_logging

logger = logging.getLogger("netsentinel.capture")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentinel-capture",
        description="Agente de captura de NetSentinel (único proceso con privilegios de red).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    build_parser().parse_args(argv)
    configure_logging(get_settings().log_level)
    logger.warning("El agente de captura todavía no está implementado (llega en la Fase 2).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
