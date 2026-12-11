"""Fabricante de una tarjeta de red a partir del OUI (3 primeros bytes de la MAC).

Incluye una tabla mínima de prefijos frecuentes. Para cobertura completa, descarga el registro
oficial del IEEE a `config/oui.csv` (no se versiona: ~4 MB):

    python -m app.analyzers.oui --download
"""

from __future__ import annotations

import csv
import sys
import urllib.request
from functools import lru_cache
from pathlib import Path

from app.core.config import get_settings

IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
LOCALLY_ADMINISTERED = "MAC aleatoria o administrada localmente"

BUILTIN: dict[str, str] = {
    "00155D": "Microsoft (Hyper-V)",
    "080027": "Oracle VirtualBox",
    "0A0027": "Oracle VirtualBox (host-only)",
    "005056": "VMware",
    "000C29": "VMware",
    "000569": "VMware",
    "525400": "QEMU/KVM",
    "B827EB": "Raspberry Pi Foundation",
    "DCA632": "Raspberry Pi Trading",
    "E45F01": "Raspberry Pi Trading",
    "D83ADD": "Raspberry Pi Trading",
    "00000C": "Cisco Systems",
    "001788": "Philips Lighting",
}


def _normalize(mac: str) -> str:
    return mac.replace(":", "").replace("-", "").replace(".", "").upper()


@lru_cache(maxsize=1)
def _ieee_table() -> dict[str, str]:
    path: Path = get_settings().config_dir / "oui.csv"
    table: dict[str, str] = {}
    if path.is_file():
        with path.open(encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.DictReader(fh):
                prefix, name = row.get("Assignment"), row.get("Organization Name")
                if prefix and name:
                    table[prefix.upper()] = name.strip()
    return table


def vendor_for(mac: str | None) -> str | None:
    if not mac:
        return None
    digits = _normalize(mac)
    if len(digits) < 6:
        return None
    prefix = digits[:6]
    name = BUILTIN.get(prefix) or _ieee_table().get(prefix)
    if name:
        return name
    if int(digits[:2], 16) & 0x02:  # bit U/L: MAC aleatoria (privacidad Wi-Fi) o virtual
        return LOCALLY_ADMINISTERED
    return None


def download(dest: Path | None = None) -> Path:
    """Descarga el registro OUI del IEEE (acción explícita del usuario)."""
    target = dest or get_settings().config_dir / "oui.csv"
    target.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(IEEE_OUI_URL, timeout=60) as response:
        target.write_bytes(response.read())
    _ieee_table.cache_clear()
    return target


if __name__ == "__main__":
    if "--download" in sys.argv:
        print(f"Registro OUI guardado en {download()}")
    else:
        print(__doc__)
