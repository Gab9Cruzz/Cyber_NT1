"""Clasificación de direcciones y tráfico: local frente a Internet.

Se usan rangos explícitos (RFC 1918, link-local, multicast, ULA...) en lugar de
`ipaddress.is_private`, que también marca como privados los rangos de documentación y otros
reservados: aquí "local" significa "no sale de la red local".
"""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Literal

AddressKind = Literal[
    "private",  # RFC 1918
    "loopback",
    "link_local",  # 169.254/16, fe80::/10
    "multicast",
    "broadcast",
    "ula",  # IPv6 fc00::/7 (RFC 4193)
    "unspecified",
    "public",
    "invalid",
]
TrafficScope = Literal["local", "internet"]

_PRIVATE_V4 = tuple(
    ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_ULA = ipaddress.IPv6Network("fc00::/7")
_LOCAL_KINDS = frozenset(
    {"private", "loopback", "link_local", "multicast", "broadcast", "ula", "unspecified"}
)


@lru_cache(maxsize=65_536)
def address_kind(ip: str) -> AddressKind:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_loopback:
        return "loopback"
    if addr.is_multicast:
        return "multicast"
    if addr.is_link_local:
        return "link_local"
    if isinstance(addr, ipaddress.IPv4Address):
        if addr == ipaddress.IPv4Address("255.255.255.255"):
            return "broadcast"
        if any(addr in net for net in _PRIVATE_V4):
            return "private"
    elif addr in _ULA:
        return "ula"
    return "public"


def is_local_address(ip: str | None) -> bool:
    return ip is not None and address_kind(ip) in _LOCAL_KINDS


def is_lan_host_address(ip: str | None) -> bool:
    """IP que puede pertenecer a un equipo de la red local (no multicast ni broadcast)."""
    return ip is not None and address_kind(ip) in {"private", "link_local", "ula"}


def traffic_scope(src_ip: str | None, dst_ip: str | None) -> TrafficScope:
    """Internet si algún extremo es una dirección pública; local en otro caso."""
    for ip in (src_ip, dst_ip):
        if ip is not None and address_kind(ip) == "public":
            return "internet"
    return "local"
