"""Nombre de servicio a partir del protocolo y los puertos (sin inspeccionar contenido)."""

from __future__ import annotations

WELL_KNOWN_PORTS: dict[int, str] = {
    20: "FTP-DATA",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    500: "IPsec",
    546: "DHCPv6",
    547: "DHCPv6",
    587: "SMTP",
    853: "DNS-over-TLS",
    993: "IMAPS",
    995: "POP3S",
    1194: "OpenVPN",
    1433: "MSSQL",
    1900: "SSDP",
    3306: "MySQL",
    3389: "RDP",
    5060: "SIP",
    5353: "mDNS",
    5355: "LLMNR",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-alt",
    8443: "HTTPS-alt",
    51820: "WireGuard",
}

_PORTLESS = {"ICMP": "ICMP", "ICMPv6": "ICMPv6", "ARP": "ARP", "IGMP": "IGMP"}


def service_name(protocol: str, src_port: int | None, dst_port: int | None) -> str:
    """Servicio de un paquete o flujo: puerto conocido más bajo, o `TCP/<puerto>`."""
    if protocol in _PORTLESS:
        return _PORTLESS[protocol]
    if protocol == "UDP" and dst_port == 443:
        return "QUIC"
    candidates = [p for p in (dst_port, src_port) if p is not None and p in WELL_KNOWN_PORTS]
    if candidates:
        return WELL_KNOWN_PORTS[min(candidates)]
    if protocol in ("TCP", "UDP"):
        # Se llama con la orientación del flujo (destino = servidor): su puerto da el servicio.
        port = dst_port if dst_port is not None else src_port
        return f"{protocol}/{port}" if port is not None else protocol
    return protocol
