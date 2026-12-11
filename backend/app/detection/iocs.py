"""Indicadores de compromiso (IOC) locales: `config/iocs.json`.

Formato (lista de objetos):
    [{"type": "ip" | "cidr" | "domain", "value": "...", "confidence": 0.0-1.0,
      "source": "de dónde viene", "description": "qué es"}]

Un dominio coincide también con sus subdominios. Ninguna lista se descarga sola: el usuario
decide qué fuentes usa (ningún dato sale del equipo para consultarlas).
"""

from __future__ import annotations

import ipaddress
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

logger = logging.getLogger("netsentinel.detection")

IocType = Literal["ip", "cidr", "domain"]


@dataclass(frozen=True, slots=True)
class Ioc:
    type: IocType
    value: str
    confidence: float
    source: str = "local"
    description: str = ""


class IocSet:
    def __init__(self, iocs: list[Ioc] | None = None) -> None:
        self.ips: dict[str, Ioc] = {}
        self.networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, Ioc]] = []
        self.domains: dict[str, Ioc] = {}
        for ioc in iocs or []:
            self.add(ioc)

    def __len__(self) -> int:
        return len(self.ips) + len(self.networks) + len(self.domains)

    def add(self, ioc: Ioc) -> None:
        if ioc.type == "ip":
            self.ips[str(ipaddress.ip_address(ioc.value))] = ioc
        elif ioc.type == "cidr":
            self.networks.append((ipaddress.ip_network(ioc.value, strict=False), ioc))
        else:
            self.domains[ioc.value.lower().strip(".")] = ioc

    def match_ip(self, ip: str | None) -> Ioc | None:
        if not ip:
            return None
        if ip in self.ips:
            return self.ips[ip]
        if self.networks:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                return None
            for network, ioc in self.networks:
                if addr.version == network.version and addr in network:
                    return ioc
        return None

    def match_domain(self, name: str | None) -> Ioc | None:
        if not name or not self.domains:
            return None
        labels = name.lower().strip(".").split(".")
        for i in range(len(labels) - 1):
            ioc = self.domains.get(".".join(labels[i:]))
            if ioc is not None:
                return ioc
        return None

    @classmethod
    def load(cls, path: Path) -> IocSet:
        if not path.is_file():
            return cls()
        try:
            raw = json.loads(path.read_text("utf-8"))
            iocs = [
                Ioc(
                    type=item["type"],
                    value=str(item["value"]),
                    confidence=float(item.get("confidence", 0.5)),
                    source=str(item.get("source", "local")),
                    description=str(item.get("description", "")),
                )
                for item in raw
            ]
            result = cls(iocs)
        except (ValueError, KeyError, TypeError) as exc:
            logger.error("No se pudo cargar %s: %s", path, exc)
            return cls()
        logger.info("Cargados %d IOC de %s", len(result), path)
        return result
