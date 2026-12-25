"""Discovery visibility diagnostics: can this process actually see the physical LAN?

Checks, each with a status (ok | warn | fail | info), a plain-language message and a remedy:
  * container runtime and network mode (host networking vs Docker bridge)
  * the selected LAN interface and subnet, and which Docker/VPN interfaces are excluded
  * Linux capabilities (CAP_NET_RAW required for ARP sweeps and raw ICMP; CAP_NET_ADMIN not required)
  * raw socket permission (AF_PACKET) and ICMP permission (raw socket, unprivileged ping group, or setuid ping)
  * neighbor (ARP) table visibility on the LAN interface
  * the gateway: does it answer ARP / ping, is it on the LAN subnet
  * DHCP lease files, nmap availability, privileged mode (flagged: not needed)

The worker runs these checks periodically and stores the result, because the worker (not the API) runs scans.
"""
from __future__ import annotations

import asyncio
import os
import socket
from datetime import datetime, timezone
from pathlib import Path

from ..config import get_settings
from . import arpscan, diagnostics, netinfo
from .proc import which

CAP_BITS = {"CAP_NET_BIND_SERVICE": 10, "CAP_NET_ADMIN": 12, "CAP_NET_RAW": 13, "CAP_SYS_ADMIN": 21, "CAP_SYS_PTRACE": 19}
ALL_CAPS_MASK = (1 << 38) - 1  # first 38 capabilities: a privileged container has (at least) all of them

COMPOSE_FIX = """services:
  api:    &lan
    network_mode: host
    cap_drop: [ALL]
    cap_add: [NET_RAW]
  worker: *lan"""


def capabilities(status_text: str | None = None) -> dict:
    """Effective capabilities of this process, parsed from /proc/self/status."""
    if status_text is None:
        try:
            status_text = Path("/proc/self/status").read_text()
        except OSError:
            return {"known": False}
    eff = 0
    for line in status_text.splitlines():
        if line.startswith("CapEff:"):
            eff = int(line.split()[1], 16)
            break
    else:
        return {"known": False}
    caps = {name: bool(eff & (1 << bit)) for name, bit in CAP_BITS.items()}
    return {"known": True, "effective_hex": f"{eff:016x}", "uid": os.getuid(), **caps,
            "privileged_like": (eff & ALL_CAPS_MASK) == ALL_CAPS_MASK}


def icmp_permission() -> dict:
    """How (and whether) this process may send ICMP echo requests."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        s.close()
        return {"ok": True, "method": "raw ICMP socket (CAP_NET_RAW)"}
    except (PermissionError, OSError):
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
        s.close()
        return {"ok": True, "method": "unprivileged ICMP datagram socket (net.ipv4.ping_group_range)"}
    except (PermissionError, OSError):
        pass
    ping = which("ping")
    if ping:
        try:
            st = os.stat(ping)
            if st.st_mode & 0o4000:
                return {"ok": True, "method": f"setuid {ping}"}
        except OSError:
            pass
        return {"ok": None, "method": f"{ping} (file capabilities unknown; verified by the gateway ping below)"}
    return {"ok": False, "method": None}


def _check(cid: str, title: str, status: str, message: str, remedy: str | None = None, data: dict | None = None) -> dict:
    return {"id": cid, "title": title, "status": status, "message": message, "remedy": remedy, "data": data or {}}


async def run(lan_override: str | None = None, active: bool = True) -> dict:
    """Run every check. ``active`` sends one ARP request and one ping to the gateway."""
    checks: list[dict] = []
    lan = await netinfo.lan_context(lan_override or None)
    caps = capabilities()

    # 1. runtime / network mode
    if lan["network_mode"] == "bridge":
        checks.append(_check("network_mode", "Container network mode", "fail",
                             f"Running on a Docker bridge network (default route via {lan['default_route_interface']}, a veth into another "
                             "network namespace). Only containers on that bridge are visible at layer 2; physical LAN devices behind your "
                             "switch cannot be discovered by ARP or the neighbor table.",
                             "Use host networking for the api and worker services (the shipped docker-compose.yml already does):\n" + COMPOSE_FIX,
                             {"in_container": lan["in_container"], "evidence": lan["container_evidence"]}))
    elif lan["in_container"]:
        checks.append(_check("network_mode", "Container network mode", "ok" if lan["network_mode"] == "host" else "warn",
                             "Running in a container with host networking: the host's interfaces are visible." if lan["network_mode"] == "host"
                             else "Running in a container; the network mode could not be determined from the interface list.",
                             None if lan["network_mode"] == "host" else "Confirm network_mode: host for the api and worker services.",
                             {"evidence": lan["container_evidence"]}))
    else:
        checks.append(_check("network_mode", "Container network mode", "ok", "Not running in a container; the host network is used directly."))

    # 2. LAN interface
    if lan["interface"]:
        extra = "" if lan.get("gateway_on_lan", True) else f" The default gateway {lan['gateway']} is not inside {lan['cidr']}."
        checks.append(_check("lan_interface", "LAN interface", "ok" if lan.get("carrier") is not False else "warn",
                             f"{lan['interface']} ({lan['interface_type']}) {lan['ip']}/{lan['prefixlen']} on {lan['cidr']}, selected because it "
                             f"{lan['reason']}.{extra}",
                             None if lan.get("carrier") is not False else "Check the cable / link of this interface.",
                             {k: lan.get(k) for k in ("interface", "interface_type", "ip", "cidr", "mac", "gateway", "carrier")}))
    else:
        checks.append(_check("lan_interface", "LAN interface", "fail", f"No physical LAN interface found: {lan['reason']}.",
                             "Use host networking, or set Settings > Discovery > LAN interface to the host's LAN NIC (e.g. eth0, enp3s0)."))
    if lan["excluded_interfaces"]:
        names = ", ".join(f"{i['name']} ({i['type']}{': ' + ', '.join(i['networks']) if i['networks'] else ''})" for i in lan["excluded_interfaces"][:12])
        checks.append(_check("excluded_interfaces", "Excluded networks", "info",
                             f"Not scanned as physical LAN: {names}. Docker bridges, container networks and VPN tunnels are ignored by discovery.",
                             data={"interfaces": lan["excluded_interfaces"]}))

    # 3. capabilities / raw sockets
    raw = arpscan.can_arp_scan()
    if raw:
        checks.append(_check("raw_socket", "Raw socket (ARP sweep)", "ok", "AF_PACKET raw sockets work: active ARP sweeps and duplicate-IP detection are available."))
    else:
        checks.append(_check("raw_socket", "Raw socket (ARP sweep)", "fail",
                             "Cannot open an AF_PACKET raw socket, so ARP sweeps are skipped. Discovery falls back to ping/TCP probes and the kernel "
                             "neighbor table, which miss devices that drop ping (most phones, many IoT devices, Windows firewalls).",
                             "Add CAP_NET_RAW to the api and worker containers (cap_add: [NET_RAW]). Privileged mode is not needed."))
    if caps.get("known"):
        msg = (f"Effective capabilities {caps['effective_hex']} (uid {caps['uid']}): CAP_NET_RAW "
               f"{'present' if caps['CAP_NET_RAW'] else 'missing'}, CAP_NET_ADMIN {'present' if caps['CAP_NET_ADMIN'] else 'not present'}"
               " (not required: NexTrace never changes interfaces, routes or ARP entries).")
        if caps["privileged_like"]:
            checks.append(_check("capabilities", "Linux capabilities", "warn", msg + " The process has every capability, as in a privileged container.",
                                 "Privileged mode is not necessary. Drop it and grant only cap_add: [NET_RAW].", caps))
        else:
            checks.append(_check("capabilities", "Linux capabilities", "ok" if caps["CAP_NET_RAW"] else "fail", msg,
                                 None if caps["CAP_NET_RAW"] else "cap_add: [NET_RAW]", caps))
    icmp = icmp_permission()
    checks.append(_check("icmp", "ICMP permission", "ok" if icmp["ok"] else ("warn" if icmp["ok"] is None else "fail"),
                         f"ICMP echo via {icmp['method']}." if icmp["method"] else "This process cannot send ICMP echo requests.",
                         None if icmp["ok"] else "Grant CAP_NET_RAW, or allow unprivileged ping with sysctl net.ipv4.ping_group_range.", icmp))

    # 4. neighbor table visibility
    neigh = await netinfo.neighbors()
    ifaces = await netinfo.list_interfaces()
    on_lan = [n for n in neigh if n["family"] == "ipv4" and n.get("mac") and n.get("interface") == lan.get("interface")]
    other = [n for n in neigh if n["family"] == "ipv4" and n.get("mac") and not netinfo.is_lan_interface(n.get("interface"), ifaces)]
    if not neigh and lan["network_mode"] != "bridge":
        checks.append(_check("neighbors", "ARP / neighbor table", "warn",
                             "The kernel neighbor table is empty or unreadable (iproute2 missing and /proc/net/arp unavailable).",
                             "The backend image ships iproute2; if you built your own image, install it."))
    else:
        checks.append(_check("neighbors", "ARP / neighbor table", "ok" if on_lan else "warn",
                             f"{len(on_lan)} IPv4 neighbor(s) visible on {lan.get('interface') or 'the LAN interface'}"
                             f"{f'; {len(other)} on Docker/VPN interfaces are ignored' if other else ''}.",
                             None if on_lan else "Run a discovery scan; the table fills as hosts are contacted.",
                             {"lan": len(on_lan), "ignored": len(other)}))

    # 5. gateway reachability
    gw = lan.get("gateway")
    if gw and active and lan["interface"]:
        res_arp = None
        if raw and lan.get("mac") and lan.get("ip"):
            try:
                rep = await asyncio.to_thread(arpscan.arp_scan, lan["interface"], lan["mac"], lan["ip"], [gw], 10, 1.0, 2)
                res_arp = rep.get(gw)
            except OSError as e:
                res_arp = None
                checks.append(_check("gateway_arp", "Gateway ARP", "warn", f"ARP probe failed: {e}"))
        ping = await diagnostics.ping(gw, count=2, timeout_s=1.0, interval_s=0.3)
        parts = []
        if res_arp is not None:
            parts.append(f"answers ARP from {', '.join(res_arp.macs)}")
        elif raw:
            parts.append("did not answer ARP")
        parts.append(f"ping {ping['received']}/{ping.get('sent', 2)} replies" + (f", {ping['avg_ms']:.1f} ms" if ping.get("avg_ms") else ""))
        ok = bool(res_arp) or bool(ping["received"])
        checks.append(_check("gateway", "Gateway reachability", "ok" if ok else "fail", f"Gateway {gw} " + "; ".join(parts) + ".",
                             None if ok else "The host cannot reach its gateway at layer 2: check the cable, the interface and the network mode.",
                             {"gateway": gw, "arp_macs": res_arp.macs if res_arp else None, "ping": {k: ping.get(k) for k in ("received", "avg_ms", "error")}}))
    elif not gw:
        checks.append(_check("gateway", "Gateway reachability", "warn", "No default gateway is configured on this host."))

    # 6. optional sources
    lease_files = [f.strip() for f in get_settings().dhcp_lease_files.split(",") if f.strip()]
    readable = [f for f in lease_files if os.access(f, os.R_OK)]
    if lease_files:
        checks.append(_check("dhcp_leases", "DHCP lease files", "ok" if readable == lease_files else "warn",
                             f"{len(readable)}/{len(lease_files)} configured lease file(s) readable.",
                             None if readable == lease_files else "Mount the lease files read-only into the containers."))
    else:
        checks.append(_check("dhcp_leases", "DHCP lease files", "info",
                             "No lease files configured. Most home/ISP routers (for example an Airtel Xstream Fiber router) do not export "
                             "their lease table; NexTrace instead listens passively for DHCP client broadcasts to learn hostnames."))
    checks.append(_check("nmap", "nmap", "ok" if which("nmap") else "info",
                         "nmap is installed (extra host discovery and service detection)." if which("nmap") else "nmap is not installed; built-in probes are used."))

    worst = "ok"
    for c in checks:
        if c["status"] == "fail":
            worst = "fail"
            break
        if c["status"] == "warn":
            worst = "warn"
    can_discover_lan = bool(lan["interface"]) and lan["network_mode"] != "bridge"
    headline = (
        "Discovery can see the physical LAN." if worst == "ok" else
        "Discovery works with reduced visibility; see the warnings." if worst == "warn" and can_discover_lan else
        "Discovery cannot see the physical LAN; see the failed checks."
    )
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(), "status": worst, "headline": headline,
        "can_discover_lan": can_discover_lan, "arp_sweep": raw and can_discover_lan, "lan": lan, "checks": checks,
        "process": "worker" if os.getenv("NEXTRACE_PROCESS") == "worker" else "api",
    }
