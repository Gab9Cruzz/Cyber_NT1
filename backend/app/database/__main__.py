"""Gestión de la base de datos: `python -m app.database migrate | revision -m "mensaje"`."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from alembic import command
from alembic.config import Config


def alembic_config(url: str | None = None) -> Config:
    config = Config()
    config.set_main_option("script_location", "app.database:migrations")
    if url:
        config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return config


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netsentinel-db")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="aplica todas las migraciones pendientes")
    rev = sub.add_parser("revision", help="genera una migración comparando con los modelos")
    rev.add_argument("-m", "--message", required=True)
    sub.add_parser("current", help="muestra la revisión aplicada")
    args = parser.parse_args(argv)

    config = alembic_config()
    if args.cmd == "migrate":
        command.upgrade(config, "head")
    elif args.cmd == "revision":
        command.revision(config, message=args.message, autogenerate=True)
    else:
        command.current(config, verbose=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
