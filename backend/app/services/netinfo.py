"""Monitoring-host network information: interfaces, addresses, routes, neighbors, DNS.

Data comes from iproute2 (`ip -j`), psutil (/proc/net/dev) and /sys/class/net.
When NexTrace runs in a container, the container must use host networking for
this to describe the host's network rather than the container's.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
from pathlib import Path

import psutil

from .proc import host_root_path, read_text, run_cmd, sys_path

VIRTUAL_KINDS = {
    "veth": "virtual",
    "bridge": "bridge",
    "vlan": "vlan",
    "macvlan": "virtual",
    "ipvlan": "virtual",
    "bond": "bond",
    "tun": "vpn",
    "tap": "virtual",
    "wireguard": "vpn",
    "vxlan": "virtual",
    "geneve": "virtual",
    "dummy": "virtual",
    "ifb": "virtual",
    "ipip": "tunnel",
    "gre": "tunnel",
    "sit": "tunnel",
}


# Docker user-defined networks are bridges named br-<12 hex>; podman/libvirt/lxd/k8s use these prefixes.
DOCKER_BRIDGE_RE = re.compile(r"^br-[0-9a-f]{12}$")
CONTAINER_BRIDGE_PREFIXES = ("cni", "podman", "virbr", "lxdbr", "lxcbr", "flannel", "cali", "weave", "kube-bridge", "vxlan.calico")
# interface types that are never treated as the physical LAN
NON_LAN_TYPES = {"loopback", "docker", "container-bridge", "vpn", "tunnel"}


async def _ip_json(*args: str) -> list[dict]:
    r = await run_cmd(["ip", "-j", *args], timeout=10)
    if r.returncode != 0 or not r.stdout.strip():
        return []
    try:
        return json.loads(r.stdout)
    except json.JSONDecodeError:
        return []


def classify_interface(name: str, link: dict) -> str:
    kind = (link.get("linkinfo") or {}).get("info_kind")
    if link.get("link_type") == "loopback" or name == "lo":
        return "loopback"
    if name.startswith("docker") or DOCKER_BRIDGE_RE.match(name):
        return "docker"
    if name.startswith(CONTAINER_BRIDGE_PREFIXES):
        return "container-bridge"
    if kind == "veth" and name.startswith("veth"):
        return "docker" if _is_docker_veth(name) else "virtual"
    if kind in VIRTUAL_KINDS:
        return VIRTUAL_KINDS[kind]
    base = sys_path("class", "net", name)
    if (base / "wireless").exists() or (base / "phy80211").exists():
        return "wireless"
    if link.get("link_type") in {"none", "ppp"} or name.startswith(("tun", "wg", "ppp", "tailscale", "zt")):
        return "vpn"
    if (base / "device").exists():
        return "ethernet"
    if link.get("link_type") == "ether":
        return "virtual"
    return "other"


def _is_docker_veth(name: str) -> bool:
    master = sys_path("class", "net", name, "master")
    try:
        target = Path(master).resolve().name
        return target.startswith("docker") or target.startswith("br-")
    except OSError:
        return False


def _speed_mbps(name: str) -> int | None:
    v = read_text(sys_path("class", "net", name, "speed"))
    try:
        s = int(v) if v is not None else None
    except ValueError:
        return None
    return s if s and s > 0 else None


def _sys_int(name: str, attr: str) -> int | None:
    v = read_text(sys_path("class", "net", name, attr))
    try:
        return int(v) if v is not None else None
    except ValueError:
        return None


def _psutil_links() -> tuple[dict, dict]:
    import socket as _s

    links: dict[str, dict] = {}
    addrs: dict[str, dict] = {}
    stats = psutil.net_if_stats()
    for name, items in psutil.net_if_addrs().items():
        st = stats.get(name)
        mac = next((a.address for a in items if a.family == psutil.AF_LINK), None)
        flags = (st.flags.upper().split(",") if st and getattr(st, "flags", "") else [])
        links[name] = {
            "ifname": name, "address": mac, "link_type": "ether" if mac and mac != "00:00:00:00:00:00" else "loopback",
            "operstate": "UP" if st and st.isup else "DOWN", "flags": flags, "mtu": st.mtu if st else None,
            "ifindex": _sys_int(name, "ifindex"),
        }
        info = []
        for a in items:
            if a.family in (_s.AF_INET, _s.AF_INET6) and a.netmask:
                addr = a.address.split("%")[0]
                try:  # netmask -> prefix length (count of set bits)
                    plen = bin(int(ipaddress.ip_address(a.netmask.split("/")[0]))).count("1")
                except ValueError:
                    continue
                info.append({"family": "inet" if a.family == _s.AF_INET else "inet6", "local": addr, "prefixlen": plen,
                             "broadcast": a.broadcast, "scope": "host" if addr.startswith(("127.", "::1")) else "global"})
        addrs[name] = {"ifname": name, "addr_info": info}
    return links, addrs


async def list_interfaces() -> list[dict]:
    links = {l["ifname"]: l for l in await _ip_json("-d", "link", "show")}
    addrs = {a["ifname"]: a for a in await _ip_json("addr", "show")}
    if not links:  # iproute2 missing or failing: fall back to psutil (addresses, MAC, flags)
        links, addrs = _psutil_links()
    counters = psutil.net_io_counters(pernic=True)
    stats = psutil.net_if_stats()
    out = []
    names = sorted(set(links) | set(counters))
    for name in names:
        link = links.get(name, {})
        a = addrs.get(name, {})
        ipv4, ipv6 = [], []
        for ai in a.get("addr_info", []):
            try:
                net = ipaddress.ip_interface(f"{ai['local']}/{ai['prefixlen']}")
            except (KeyError, ValueError):
                continue
            entry = {
                "address": ai["local"],
                "prefixlen": ai["prefixlen"],
                "network": str(net.network),
                "netmask": str(net.netmask),
                "broadcast": ai.get("broadcast"),
                "scope": ai.get("scope"),
            }
            (ipv4 if ai.get("family") == "inet" else ipv6).append(entry)
        c = counters.get(name)
        st = stats.get(name)
        carrier = _sys_int(name, "carrier")
        out.append(
            {
                "name": name,
                "index": link.get("ifindex"),
                "type": classify_interface(name, link),
                "kind": (link.get("linkinfo") or {}).get("info_kind"),
                "status": (link.get("operstate") or ("UP" if st and st.isup else "DOWN")).lower(),
                "admin_up": "UP" in link.get("flags", []),
                "carrier": None if carrier is None else bool(carrier),
                "mac": link.get("address") if link.get("link_type") == "ether" else None,
                "mtu": link.get("mtu") or (st.mtu if st else None),
                "speed_mbps": _speed_mbps(name) or (st.speed if st and st.speed else None),
                "duplex": read_text(sys_path("class", "net", name, "duplex")),
                "master": link.get("master"),
                "vlan_id": ((link.get("linkinfo") or {}).get("info_data") or {}).get("id"),
                "ipv4": ipv4,
                "ipv6": ipv6,
                "rx_bytes": c.bytes_recv if c else None,
                "tx_bytes": c.bytes_sent if c else None,
                "rx_packets": c.packets_recv if c else None,
                "tx_packets": c.packets_sent if c else None,
                "rx_errors": c.errin if c else None,
                "tx_errors": c.errout if c else None,
                "rx_drops": c.dropin if c else None,
                "tx_drops": c.dropout if c else None,
            }
        )
    return out


async def routes() -> list[dict]:
    out = []
    for fam, args in (("ipv4", ["route", "show", "table", "all"]), ("ipv6", ["-6", "route", "show", "table", "all"])):
        for r in await _ip_json(*args):
            table = r.get("table", "main")
            if table == "local" and fam == "ipv6" and r.get("type") == "local":
                pass
            dst = r.get("dst", "")
            prefix = None
            if dst == "default":
                prefix = 0
            elif "/" in dst:
                prefix = int(dst.split("/")[1])
            elif dst:
                prefix = 32 if fam == "ipv4" else 128
            netmask = None
            if fam == "ipv4" and prefix is not None:
                netmask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
            out.append(
                {
                    "family": fam,
                    "destination": dst,
                    "prefix": prefix,
                    "netmask": netmask,
                    "gateway": r.get("gateway"),
                    "interface": r.get("dev"),
                    "metric": r.get("metric"),
                    "protocol": r.get("protocol"),
                    "scope": r.get("scope"),
                    "type": r.get("type", "unicast"),
                    "table": table,
                    "source": r.get("prefsrc"),
                    "flags": r.get("flags", []),
                }
            )
    return out


async def neighbors() -> list[dict]:
    out = []
    for fam, args in (("ipv4", ["-4", "neigh", "show"]), ("ipv6", ["-6", "neigh", "show"])):
        for n in await _ip_json(*args):
            state = n.get("state") or []
            out.append(
                {
                    "family": fam,
                    "protocol": "ARP" if fam == "ipv4" else "NDP",
                    "ip": n.get("dst"),
                    "mac": n.get("lladdr"),
                    "interface": n.get("dev"),
                    "state": ",".join(state) if state else None,
                    "router": "router" in n,
                    "type": "permanent" if "PERMANENT" in state else ("noarp" if "NOARP" in state else "dynamic"),
                }
            )
    if not out:
        # Fallback to /proc/net/arp when iproute2 is unavailable.
        try:
            lines = Path("/proc/net/arp").read_text().splitlines()[1:]
        except OSError:
            lines = []
        for line in lines:
            p = line.split()
            if len(p) >= 6:
                out.append(
                    {
                        "family": "ipv4",
                        "protocol": "ARP",
                        "ip": p[0],
                        "mac": p[3] if p[3] != "00:00:00:00:00:00" else None,
                        "interface": p[5],
                        "state": "COMPLETE" if p[2] == "0x2" else ("PERMANENT" if p[2] == "0x6" else p[2]),
                        "router": False,
                        "type": "dynamic",
                    }
                )
    return out


def dns_config() -> dict:
    servers, search, options = [], [], []
    path = Path(host_root_path("/etc/resolv.conf"))
    if not path.exists():
        path = Path("/etc/resolv.conf")
    try:
        for line in path.read_text().splitlines():
            parts = line.split()
            if not parts or parts[0].startswith(("#", ";")):
                continue
            if parts[0] == "nameserver" and len(parts) > 1:
                servers.append(parts[1])
            elif parts[0] in {"search", "domain"}:
                search.extend(parts[1:])
            elif parts[0] == "options":
                options.extend(parts[1:])
    except OSError:
        pass
    # systemd-resolved stub: report upstream servers when available
    upstream = []
    if servers == ["127.0.0.53"]:
        alt = Path(host_root_path("/run/systemd/resolve/resolv.conf"))
        try:
            for line in alt.read_text().splitlines():
                p = line.split()
                if len(p) > 1 and p[0] == "nameserver":
                    upstream.append(p[1])
        except OSError:
            pass
    return {"servers": servers, "upstream_servers": upstream, "search_domains": search, "options": options, "source": str(path)}


async def primary_network() -> dict:
    """Detect the monitoring host's primary interface, IP, subnet and gateway."""
    rts = await _ip_json("route", "show", "default")
    gw = dev = None
    if rts:
        best = sorted(rts, key=lambda r: r.get("metric", 0))[0]
        gw, dev = best.get("gateway"), best.get("dev")
    ip = prefix = None
    if dev:
        for a in await _ip_json("-4", "addr", "show", "dev", dev):
            for ai in a.get("addr_info", []):
                if ai.get("family") == "inet":
                    ip, prefix = ai["local"], ai["prefixlen"]
                    break
    result = {
        "hostname": socket.gethostname(),
        "interface": dev,
        "ip": ip,
        "gateway": gw,
        "dns_servers": dns_config()["servers"],
        "detected": bool(ip),
    }
    if ip and prefix is not None:
        net = ipaddress.ip_interface(f"{ip}/{prefix}").network
        result.update(
            {
                "prefixlen": prefix,
                "subnet": str(net),
                "netmask": str(net.netmask),
                "network_address": str(net.network_address),
                "broadcast": str(net.broadcast_address),
            }
        )
    return result


async def local_subnets() -> list[dict]:
    """All directly connected IPv4 subnets on LAN-capable interfaces (no loopback, Docker/container bridges, VPNs)."""
    out = []
    for iface in await list_interfaces():
        if iface["type"] in NON_LAN_TYPES or iface["status"] == "down":
            continue
        for a in iface["ipv4"]:
            if a["prefixlen"] >= 31:
                continue
            out.append({"interface": iface["name"], "cidr": a["network"], "ip": a["address"]})
    return out


async def ethtool_info(name: str) -> dict:
    """Optional link details from ethtool (speed/duplex/link detected)."""
    if not name.replace("-", "").replace(".", "").replace("_", "").isalnum() or len(name) > 15:
        return {}
    r = await run_cmd(["ethtool", name], timeout=5)
    if r.returncode != 0:
        return {}
    info = {}
    for line in r.stdout.splitlines():
        line = line.strip()
        for key in ("Speed", "Duplex", "Link detected", "Port", "Auto-negotiation"):
            if line.startswith(key + ":"):
                info[key.lower().replace(" ", "_").replace("-", "_")] = line.split(":", 1)[1].strip()
    return info


# --------------------------------------------------------------------------- LAN / container awareness
def container_runtime() -> dict:
    """Detect whether this process runs inside a container (Docker, Podman, containerd, Kubernetes)."""
    evidence = []
    if Path("/.dockerenv").exists():
        evidence.append("/.dockerenv present")
    if Path("/run/.containerenv").exists():
        evidence.append("/run/.containerenv present (podman)")
    try:
        cg = Path("/proc/1/cgroup").read_text(errors="ignore")
        for word in ("docker", "containerd", "kubepods", "libpod"):
            if word in cg:
                evidence.append(f"/proc/1/cgroup mentions {word}")
                break
    except OSError:
        pass
    if os.getenv("NEXTRACE_IN_CONTAINER", "").lower() in ("1", "true", "yes"):
        evidence.append("NEXTRACE_IN_CONTAINER is set")
    return {"in_container": bool(evidence), "evidence": evidence}


def _link_netns_peer(link: dict) -> bool:
    """True when the interface is one end of a veth pair whose peer lives in another network namespace.

    Inside a Docker bridge-networked container, eth0 is exactly that (``link_netnsid`` is set). With host
    networking the container shares the host's namespace and sees the real NIC instead.
    """
    return (link.get("linkinfo") or {}).get("info_kind") == "veth" and "link_netnsid" in link


def pick_lan_interface(ifaces: list[dict], default_dev: str | None, override: str | None = None) -> tuple[dict | None, str]:
    """Choose the interface that faces the physical LAN. Returns (iface, reason)."""
    by_name = {i["name"]: i for i in ifaces}
    if override:
        i = by_name.get(override)
        if i is None:
            return None, f"configured LAN interface {override!r} does not exist on this host"
        return i, f"configured in Settings > Discovery (lan_interface={override})"

    def usable(i: dict) -> bool:
        return i["type"] not in NON_LAN_TYPES and i["status"] != "down" and any(a["prefixlen"] < 31 for a in i["ipv4"])

    if default_dev and default_dev in by_name and usable(by_name[default_dev]):
        return by_name[default_dev], f"carries the default route ({default_dev})"
    rank = {"ethernet": 0, "bond": 1, "bridge": 2, "vlan": 3, "wireless": 4}
    cands = sorted((i for i in ifaces if usable(i)), key=lambda i: (rank.get(i["type"], 9), i["name"]))
    for i in cands:
        for a in i["ipv4"]:
            try:
                if ipaddress.ip_address(a["address"]).is_private:
                    return i, f"first {i['type']} interface with a private IPv4 address"
            except ValueError:
                continue
    if cands:
        return cands[0], f"first usable {cands[0]['type']} interface"
    return None, "no usable LAN interface (only loopback, Docker bridges, VPN or interfaces without IPv4)"


async def lan_context(override: str | None = None) -> dict:
    """The monitoring host's real LAN: interface, address, subnet, gateway, plus how this process sees the network.

    ``network_mode`` is ``host`` when the process shares the host's network namespace (bare metal, or Docker with
    ``network_mode: host``), ``bridge`` when it sits behind a container veth (Docker bridge/user networks: only
    other containers are reachable at layer 2), ``unknown`` when it cannot be determined.
    """
    links = {l["ifname"]: l for l in await _ip_json("-d", "link", "show")}
    ifaces = await list_interfaces()
    rts = await _ip_json("route", "show", "default")
    gw = dev = None
    if rts:
        best = sorted(rts, key=lambda r: r.get("metric", 0))[0]
        gw, dev = best.get("gateway"), best.get("dev")
    runtime = container_runtime()
    warnings: list[str] = []
    mode = "unknown"
    default_link = links.get(dev or "", {})
    if dev and _link_netns_peer(default_link):
        mode = "bridge"
    elif links:
        has_physical = any(i["type"] in ("ethernet", "wireless", "bond") for i in ifaces)
        has_docker_bridge = any(i["type"] == "docker" for i in ifaces)
        mode = "host" if (has_physical or has_docker_bridge or not runtime["in_container"]) else "unknown"
    elif not runtime["in_container"]:
        mode = "host"
    iface, reason = pick_lan_interface(ifaces, dev, override)
    if mode == "bridge":
        warnings.append(
            f"This process runs on a Docker bridge network: its default route leaves through {dev}, a veth pair into "
            f"another network namespace. ARP, neighbor-table and passive discovery can only see other containers on "
            f"that bridge, not the physical LAN. Run the api and worker services with network_mode: host."
        )
        iface = None
        reason = "network namespace is a container bridge; the physical LAN is not directly attached"
    out: dict = {
        "network_mode": mode, "in_container": runtime["in_container"], "container_evidence": runtime["evidence"],
        "default_route_interface": dev, "gateway": gw, "interface": None, "interface_type": None, "reason": reason,
        "ip": None, "prefixlen": None, "cidr": None, "mac": None, "warnings": warnings,
        "excluded_interfaces": [{"name": i["name"], "type": i["type"], "networks": [a["network"] for a in i["ipv4"]]}
                                for i in ifaces if i["type"] in NON_LAN_TYPES and i["type"] != "loopback"],
    }
    if iface:
        a = next((a for a in iface["ipv4"] if a["prefixlen"] < 31), iface["ipv4"][0] if iface["ipv4"] else None)
        out.update({"interface": iface["name"], "interface_type": iface["type"], "mac": iface.get("mac"),
                    "status": iface["status"], "carrier": iface.get("carrier")})
        if a:
            out.update({"ip": a["address"], "prefixlen": a["prefixlen"], "cidr": a["network"]})
        if gw and a:
            try:
                if ipaddress.ip_address(gw) not in ipaddress.ip_network(a["network"]):
                    out["gateway_on_lan"] = False
                else:
                    out["gateway_on_lan"] = True
            except ValueError:
                pass
        if iface["type"] == "wireless":
            warnings.append("The LAN interface is wireless. Many access points isolate clients or limit broadcast ARP, "
                            "so some wired devices may only be found by ICMP/TCP probes.")
        if iface.get("carrier") is False:
            warnings.append(f"{iface['name']} reports no carrier (cable unplugged or link down).")
    return out


def is_lan_interface(name: str | None, ifaces: list[dict]) -> bool:
    """True if a neighbor-table entry on this interface can describe the physical LAN."""
    if not name:
        return False
    i = next((x for x in ifaces if x["name"] == name), None)
    return bool(i) and i["type"] not in NON_LAN_TYPES
