"""MAC vendor lookup using the IEEE OUI registry shipped with nmap (nmap-mac-prefixes)."""
from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path

from ..config import get_settings

log = logging.getLogger("nextrace.oui")


@lru_cache
def _table() -> dict[str, str]:
    table: dict[str, str] = {}
    path = Path(get_settings().oui_file)
    if not path.exists():
        log.warning("OUI database %s not found; vendor lookup disabled", path)
        return table
    for line in path.read_text(errors="ignore").splitlines():
        if not line or line.startswith("#"):
            continue
        prefix, _, vendor = line.partition(" ")
        table[prefix.strip().upper()] = vendor.strip()
    return table


def lookup(mac: str | None) -> str | None:
    if not mac:
        return None
    hexmac = mac.replace(":", "").replace("-", "").upper()
    if len(hexmac) < 6:
        return None
    first_octet = int(hexmac[:2], 16)
    if first_octet & 0x02:
        return "Locally administered (randomized/virtual)"
    t = _table()
    # nmap file contains 6, 7 and 9 hex-digit prefixes (MA-L, MA-M, MA-S)
    for n in (9, 7, 6):
        v = t.get(hexmac[:n])
        if v:
            return v
    return None
