"""Oráculo independiente (D-11): cuenta bytes con la disección de tshark, no con NetSentinel.

Uso (desde la raíz; usa `tshark` del PATH o, si no, el de WSL Ubuntu-22.04):
    backend\\.venv\\Scripts\\python.exe tests\\fixtures\\tshark_oracle.py

Genera `<nombre>.tshark.json` junto a cada pcap. Las pruebas comparan las estadísticas de
NetSentinel con estos valores; si tshark está disponible, también lo ejecutan en vivo.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
PCAPS = ["basic_mix", "port_scan", "beaconing", "dns_suspicious"]
FIELDS = [
    "frame.len",
    "eth.src",
    "eth.dst",
    "arp.opcode",
    "ip.src",
    "ip.dst",
    "ip.proto",
    "ipv6.src",
    "ipv6.dst",
    "ipv6.nxt",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
]
IP_PROTOCOLS = {"1": "ICMP", "2": "IGMP", "6": "TCP", "17": "UDP", "58": "ICMPv6"}
SERVICE_PORTS = {"53": "DNS", "80": "HTTP", "123": "NTP", "443": "HTTPS", "445": "SMB"}


def tshark_command() -> list[str] | None:
    if shutil.which("tshark"):
        return ["tshark"]
    if shutil.which("wsl"):
        probe = subprocess.run(  # noqa: S603 - comando fijo
            ["wsl", "-d", "Ubuntu-22.04", "--", "which", "tshark"],  # noqa: S607
            capture_output=True,
            check=False,
        )
        if probe.returncode == 0:
            return ["wsl", "-d", "Ubuntu-22.04", "--", "tshark"]
    return None


def _wsl_path(path: Path) -> str:
    drive, rest = path.drive.rstrip(":").lower(), path.as_posix().split(":", 1)[-1]
    return f"/mnt/{drive}{rest}"


def oracle(pcap: Path, tshark: list[str]) -> dict[str, object]:
    target = _wsl_path(pcap) if tshark[0] == "wsl" else str(pcap)
    # Separador "," y no "|": wsl pasa los argumentos por una shell.
    args = [*tshark, "-r", target, "-T", "fields", "-E", "separator=,", "-E", "occurrence=f"]
    for name in FIELDS:
        args += ["-e", name]
    out = subprocess.run(args, capture_output=True, text=True, check=True).stdout  # noqa: S603
    by_proto: Counter[str] = Counter()
    by_mac: Counter[str] = Counter()
    by_ip: Counter[str] = Counter()
    by_service: Counter[str] = Counter()
    total = frames = 0
    for line in out.splitlines():
        row = dict(zip(FIELDS, line.split(","), strict=True))
        size = int(row["frame.len"])
        total += size
        frames += 1
        if row["arp.opcode"]:
            proto = "ARP"
        elif row["ip.proto"]:
            proto = IP_PROTOCOLS.get(row["ip.proto"], "OTHER")
        elif row["ipv6.nxt"]:
            proto = IP_PROTOCOLS.get(row["ipv6.nxt"], "OTHER")
        else:
            proto = "OTHER"
        by_proto[proto] += size
        for mac in {row["eth.src"], row["eth.dst"]}:
            if mac and not int(mac[:2], 16) & 1:  # solo unicast
                by_mac[mac] += size
        for ip in {row["ip.src"], row["ip.dst"], row["ipv6.src"], row["ipv6.dst"]} - {""}:
            by_ip[ip] += size
        ports = {row["tcp.srcport"], row["tcp.dstport"], row["udp.srcport"], row["udp.dstport"]}
        services = {SERVICE_PORTS[p] for p in ports if p in SERVICE_PORTS}
        if len(services) == 1:
            by_service[services.pop()] += size
    return {
        "frames": frames,
        "total_bytes": total,
        "bytes_by_protocol": dict(sorted(by_proto.items())),
        "bytes_by_mac": dict(sorted(by_mac.items())),
        "bytes_by_ip": dict(sorted(by_ip.items())),
        "bytes_by_service": dict(sorted(by_service.items())),
    }


def main() -> int:
    tshark = tshark_command()
    if tshark is None:
        print("tshark no está disponible (ni en el PATH ni en WSL)", file=sys.stderr)
        return 1
    for name in PCAPS:
        data = oracle(HERE / f"{name}.pcap", tshark)
        (HERE / f"{name}.tshark.json").write_text(json.dumps(data, indent=2) + "\n", "utf-8")
        print(f"{name}: {data['frames']} tramas, {data['total_bytes']} bytes (tshark)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
