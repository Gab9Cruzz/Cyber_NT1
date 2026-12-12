"""Punto de entrada del agente de captura: `python -m app.capture`.

Ejemplos:
  python -m app.capture --list-interfaces
  python -m app.capture --interface Wi-Fi                 (requiere Npcap y administrador)
  python -m app.capture --pcap captura.pcap --output jsonl
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

import redis

from app import __version__
from app.capture.agent import CaptureAgent
from app.capture.parser import LocalIdentity
from app.capture.publishers import JsonlPublisher, Publisher, RedisStreamPublisher
from app.capture.sources import (
    CAPTURE_SWITCH_INTERVAL,
    CaptureError,
    CaptureSource,
    CaptureUnavailableError,
    LiveCaptureSource,
    PcapFileSource,
    find_interface,
    list_interfaces,
)
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging

logger = logging.getLogger("netsentinel.capture")

EXIT_OK, EXIT_ERROR, EXIT_UNAVAILABLE = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentinel-capture",
        description="Agente de captura de NetSentinel (único proceso con privilegios de red).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--list-interfaces", action="store_true", help="lista las interfaces y termina"
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--interface", "-i", help="interfaz de captura (por defecto, la del SO)")
    source.add_argument("--pcap", type=Path, help="lee un archivo pcap/pcapng en vez de capturar")
    parser.add_argument("--bpf", help="filtro BPF, p. ej. 'not port 22'")
    parser.add_argument(
        "--local-ip",
        action="append",
        default=[],
        help="IP de este equipo (para la dirección entrante/saliente); repetible",
    )
    parser.add_argument("--output", choices=("redis", "jsonl"), default="redis")
    parser.add_argument("--out-file", type=Path, help="archivo JSONL (por defecto, stdout)")
    return parser


def _print_interfaces(out: TextIO) -> None:
    for info in list_interfaces():
        marker = "*" if info.is_default else " "
        ips = ", ".join(info.ips) or "-"
        out.write(f"{marker} {info.name}\t{info.description}\t{info.mac or '-'}\t{ips}\n")


def _make_publisher(args: argparse.Namespace, settings: Settings) -> Publisher:
    if args.output == "jsonl":
        out = args.out_file.open("a", encoding="utf-8") if args.out_file else sys.stdout
        return JsonlPublisher(out)
    client = redis.Redis.from_url(settings.redis_url)
    client.ping()  # falla pronto y con claridad si Redis no está levantado
    return RedisStreamPublisher(client, maxlen=settings.events_stream_maxlen)


def run(args: argparse.Namespace, settings: Settings) -> int:
    local_ips = [*settings.capture_local_ips, *args.local_ip]
    if args.pcap:
        pcap: Path = args.pcap
        local = LocalIdentity.of(local_ips)

        def factory() -> CaptureSource:
            return PcapFileSource(pcap)

        description = f"pcap {pcap}"
    else:
        info = find_interface(args.interface or settings.capture_interface)
        local = LocalIdentity.of([*info.ips, *local_ips], [info.mac] if info.mac else [])
        bpf = args.bpf if args.bpf is not None else settings.capture_bpf

        def factory() -> CaptureSource:
            return LiveCaptureSource(info.name, bpf)

        sys.setswitchinterval(CAPTURE_SWITCH_INTERVAL)  # que el lector no espere al consumidor

        description = f"interfaz {info.name} ({info.description})"

    publisher = _make_publisher(args, settings)
    agent = CaptureAgent(factory, publisher, local)
    signal.signal(signal.SIGINT, lambda *_: agent.stop())
    logger.info("Agente %s iniciado: %s -> %s", __version__, description, args.output)
    try:
        stats = agent.run()
    finally:
        publisher.close()
    logger.info(
        "Agente terminado: %d paquetes, %d bytes, %d malformados, %d errores de interfaz",
        stats.packets,
        stats.bytes,
        stats.malformed,
        stats.interface_errors,
    )
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    configure_logging(settings.log_level)
    try:
        if args.list_interfaces:
            _print_interfaces(sys.stdout)
            return EXIT_OK
        return run(args, settings)
    except CaptureUnavailableError as exc:
        logger.error("%s", exc)
        return EXIT_UNAVAILABLE
    except CaptureError as exc:
        logger.error("%s", exc)
        return EXIT_ERROR
    except redis.RedisError as exc:
        logger.error("No se pudo conectar con Redis (%s). ¿Está levantada la infraestructura?", exc)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
