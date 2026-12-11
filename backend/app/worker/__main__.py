"""Punto de entrada: `python -m app.worker`."""

import argparse
import logging
import sys
from collections.abc import Sequence

from app import __version__
from app.core.config import get_settings
from app.core.logging import configure_logging

logger = logging.getLogger("netsentinel.worker")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentinel-worker",
        description="Worker de NetSentinel: flujos, estadísticas y alertas.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    build_parser().parse_args(argv)
    configure_logging(get_settings().log_level)
    logger.warning("El worker todavía no está implementado (llega en la Fase 3).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
