"""Read-only Wi-Fi information for the monitoring host.

Wireless interfaces are detected from sysfs (`/sys/class/net/<if>/wireless` or `phy80211`).
Link details come from `iw dev <if> link` / `iw dev <if> info` (no scanning, no changes) and
signal quality from /proc/net/wireless. `nmcli` is used only when it is installed and can
reach NetworkManager. Hosts without Wi-Fi simply report no wireless interfaces.
"""
from __future__ import annotations

import os
import re

from .proc import proc_path, read_text, run_cmd, sys_path, which


def freq_to_channel(freq: float | None) -> int | None:
    if not freq:
        return None
    f = int(round(freq))
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5000 <= f < 5925:
        return (f - 5000) // 5
    if 5955 <= f <= 7115:
        return (f - 5950) // 5
    return None


def band(freq: float | None) -> str | None:
    if not freq:
        return None
    return "2.4 GHz" if freq < 3000 else ("5 GHz" if freq < 5925 else "6 GHz")


def wireless_interfaces() -> list[str]:
    base = sys_path("class", "net")
    try:
        names = os.listdir(base)
    except OSError:
        return []
    return sorted(n for n in names if (base / n / "wireless").exists() or (base / n / "phy80211").exists())


def parse_proc_wireless(text: str | None) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in (text or "").splitlines()[2:]:
        m = re.match(r"\s*(\S+):\s+\S+\s+([\d.\-]+)\.?\s+([\d.\-]+)\.?\s+([\d.\-]+)", line)
        if m:
            out[m.group(1)] = {"link_quality": float(m.group(2)), "signal_dbm": float(m.group(3)), "noise_dbm": float(m.group(4))}
    return out


def parse_iw_link(text: str) -> dict:
    if "Not connected" in text:
        return {"connected": False}
    d: dict = {"connected": "Connected to" in text}
    m = re.search(r"Connected to ([0-9a-fA-F:]{17})", text)
    if m:
        d["bssid"] = m.group(1).lower()
    for key, pat, conv in (("ssid", r"SSID: (.+)", str), ("freq_mhz", r"freq: ([\d.]+)", float),
                           ("signal_dbm", r"signal: (-?\d+) dBm", int), ("rx_bitrate", r"rx bitrate: (.+)", str),
                           ("tx_bitrate", r"tx bitrate: (.+)", str)):
        m = re.search(pat, text)
        if m:
            d[key] = conv(m.group(1).strip())
    m = re.search(r"tx bitrate: ([\d.]+) MBit/s", text)
    if m:
        d["link_speed_mbps"] = float(m.group(1))
    return d


def parse_iw_info(text: str) -> dict:
    d: dict = {}
    for key, pat in (("type", r"type (\S+)"), ("channel_info", r"channel (\d+ \([^)]*\)[^\n]*)"), ("txpower", r"txpower ([\d.]+ dBm)")):
        m = re.search(pat, text)
        if m:
            d[key] = m.group(1)
    return d


async def info() -> dict:
    ifaces = wireless_interfaces()
    proc = parse_proc_wireless(read_text(proc_path("net", "wireless")))
    have_iw, have_nmcli = bool(which("iw")), bool(which("nmcli"))
    result = {"available": bool(ifaces), "tools": {"iw": have_iw, "nmcli": have_nmcli}, "interfaces": [], "notes": []}
    if not ifaces:
        result["notes"].append("No wireless interfaces were found on the monitoring host (checked /sys/class/net).")
        return result
    for name in ifaces:
        d: dict = {"interface": name, "status": read_text(sys_path("class", "net", name, "operstate"), "unknown"),
                   "mac": read_text(sys_path("class", "net", name, "address"))}
        d.update(proc.get(name, {}))
        if have_iw:
            r = await run_cmd(["iw", "dev", name, "link"], timeout=5)
            if r.returncode == 0:
                d.update(parse_iw_link(r.stdout))
            else:
                d["iw_error"] = (r.stderr.strip() or "iw failed")[:200]
            r2 = await run_cmd(["iw", "dev", name, "info"], timeout=5)
            if r2.returncode == 0:
                d.update(parse_iw_info(r2.stdout))
        if d.get("freq_mhz"):
            d["channel"] = freq_to_channel(d["freq_mhz"])
            d["band"] = band(d["freq_mhz"])
        if have_nmcli and not d.get("ssid"):
            r = await run_cmd(["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY", "device", "wifi", "list",
                               "ifname", name, "--rescan", "no"], timeout=8)
            if r.returncode == 0:
                for line in r.stdout.splitlines():
                    parts = re.split(r"(?<!\\):", line)
                    if parts and parts[0] == "yes" and len(parts) >= 8:
                        d.update(ssid=parts[1], bssid=parts[2].replace("\\", "").lower(), channel=int(parts[3] or 0) or None,
                                 rate=parts[5], signal_pct=int(parts[6] or 0), security=parts[7], connected=True)
        result["interfaces"].append(d)
    if not have_iw and not have_nmcli:
        result["notes"].append("Neither iw nor nmcli is installed; only /proc/net/wireless signal data is available.")
    return result
