"""Monitoring-host system information collected from psutil, /proc and /sys.

Nothing here is synthesized: when a value cannot be read it is returned as None
and the UI shows it as unavailable.
"""
from __future__ import annotations

import os
import platform
import re
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

import psutil

from ..config import get_settings
from .proc import host_root_path, in_container, monitoring_scope, proc_path, read_text, sys_path

PSEUDO_FS = {
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "securityfs", "pstore",
    "bpf", "debugfs", "tracefs", "configfs", "fusectl", "mqueue", "hugetlbfs", "autofs", "binfmt_misc",
    "nsfs", "rpc_pipefs", "efivarfs", "ramfs", "squashfs", "overlay", "fuse.lxcfs", "nfsd", "selinuxfs",
    "fuse.gvfsd-fuse", "fuse.portal",
}


def _os_release() -> dict:
    out = {}
    candidates = [host_root_path("/etc/os-release"), host_root_path("/usr/lib/os-release")]
    if candidates[0] == "/etc/os-release" or not get_settings().host_monitoring:
        candidates.append("/etc/os-release")  # never report the container's OS as the host's
    for p in dict.fromkeys(candidates):
        try:
            for line in Path(p).read_text().splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    out[k] = v.strip().strip('"')
            if out:
                out["_source"] = p
                return out
        except OSError:
            continue
    return out


def _cpu_model() -> str | None:
    txt = read_text(proc_path("cpuinfo")) or ""
    for line in txt.splitlines():
        if line.lower().startswith(("model name", "hardware", "cpu model", "processor\t: arm")):
            return line.split(":", 1)[1].strip()
    return platform.processor() or None


def _hypervisor_flag() -> bool:
    return " hypervisor" in (read_text(proc_path("cpuinfo")) or "")


def _dmi(field: str) -> str | None:
    v = read_text(sys_path("class", "dmi", "id", field))
    if v and v.lower() not in {"to be filled by o.e.m.", "default string", "not specified", "none"}:
        return v
    return None


def virtualization() -> dict:
    vendor = (_dmi("sys_vendor") or "").lower()
    product = (_dmi("product_name") or "").lower()
    guess = None
    for needle, name in (
        ("kvm", "KVM"), ("qemu", "QEMU"), ("vmware", "VMware"), ("virtualbox", "VirtualBox"),
        ("microsoft corporation", "Hyper-V"), ("xen", "Xen"), ("amazon ec2", "AWS EC2"),
        ("google compute", "Google Compute Engine"), ("droplet", "DigitalOcean"), ("proxmox", "Proxmox"),
        ("firecracker", "Firecracker"),
    ):
        if needle in vendor or needle in product:
            guess = name
            break
    if guess is None and _hypervisor_flag():
        guess = "virtual machine (hypervisor CPU flag present)"
    return {
        "hypervisor": guess,
        "is_virtual": guess is not None,
        "nextrace_in_container": in_container(),
        "system_vendor": _dmi("sys_vendor"),
        "product_name": _dmi("product_name"),
        "board_vendor": _dmi("board_vendor"),
        "board_name": _dmi("board_name"),
        "bios_version": _dmi("bios_version"),
    }


def temperatures() -> list[dict]:
    out = []
    try:
        temps = psutil.sensors_temperatures() or {}
    except (AttributeError, OSError):
        temps = {}
    for chip, entries in temps.items():
        for e in entries:
            out.append({"chip": chip, "label": e.label or chip, "current": e.current, "high": e.high, "critical": e.critical})
    return out


def system_overview() -> dict:
    osr = _os_release()
    uname = platform.uname()
    boot = psutil.boot_time()
    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    try:
        load = os.getloadavg() if monitoring_scope() != "host" or get_settings().host_proc == "/proc" else _host_load()
    except OSError:
        load = None
    freq = None
    try:
        f = psutil.cpu_freq()
        freq = {"current_mhz": f.current, "max_mhz": f.max} if f else None
    except (OSError, NotImplementedError, FileNotFoundError):
        pass
    host = read_text(proc_path("sys", "kernel", "hostname")) or socket.gethostname()
    return {
        "scope": monitoring_scope(),
        "host_monitoring": get_settings().host_monitoring,
        "hostname": host,
        "os": osr.get("PRETTY_NAME") or f"{uname.system}",
        "os_name": osr.get("NAME"),
        "os_version": osr.get("VERSION") or osr.get("VERSION_ID"),
        "kernel": read_text(proc_path("sys", "kernel", "osrelease")) or uname.release,
        "architecture": uname.machine,
        "cpu_model": _cpu_model(),
        "cpu_cores": psutil.cpu_count(logical=False),
        "cpu_threads": psutil.cpu_count(logical=True),
        "cpu_freq": freq,
        "cpu_pct": psutil.cpu_percent(interval=None),
        "load_avg": list(load) if load else None,
        "mem_total": vm.total, "mem_used": vm.total - vm.available, "mem_available": vm.available, "mem_pct": vm.percent,
        "swap_total": sw.total, "swap_used": sw.used, "swap_pct": sw.percent,
        "boot_time": datetime.fromtimestamp(boot, timezone.utc).isoformat(),
        "uptime_s": int(time.time() - boot),
        "temperatures": temperatures(),
        "virtualization": virtualization(),
        "container_limits": cgroup_limits() if in_container() else None,
    }


def _host_load():
    txt = read_text(proc_path("loadavg"))
    if not txt:
        return None
    p = txt.split()
    return float(p[0]), float(p[1]), float(p[2])


def load_avg():
    try:
        if get_settings().host_monitoring:
            return _host_load()
        return os.getloadavg()
    except OSError:
        return None


def cgroup_limits() -> dict:
    """Limits applied to the NexTrace container itself (cgroup v2), to distinguish from host totals."""
    base = Path("/sys/fs/cgroup")
    mem = read_text(base / "memory.max")
    cpu = read_text(base / "cpu.max")
    cur = read_text(base / "memory.current")
    out = {"memory_max": None, "memory_current": None, "cpu_quota_cores": None}
    if mem and mem != "max":
        out["memory_max"] = int(mem)
    if cur:
        out["memory_current"] = int(cur)
    if cpu and not cpu.startswith("max"):
        q, p = cpu.split()
        out["cpu_quota_cores"] = round(int(q) / int(p), 2)
    return out


def _mount_entries() -> list[tuple[str, str, str, str]]:
    s = get_settings()
    src = proc_path("1", "mounts") if s.host_monitoring else Path("/proc/self/mounts")
    out = []
    try:
        for line in Path(src).read_text().splitlines():
            p = line.split()
            if len(p) >= 4:
                out.append((p[0], p[1].replace("\\040", " "), p[2], p[3]))
    except OSError:
        for part in psutil.disk_partitions(all=False):
            out.append((part.device, part.mountpoint, part.fstype, part.opts))
    return out


def filesystems() -> list[dict]:
    seen = set()
    out = []
    for device, mount, fstype, opts in _mount_entries():
        if fstype in PSEUDO_FS or mount.startswith(("/proc", "/sys", "/dev", "/run/user", "/snap/")):
            continue
        if get_settings().host_monitoring and mount.startswith(get_settings().host_root.rstrip("/") + "/"):
            continue
        key = (device, mount)
        if key in seen:
            continue
        seen.add(key)
        path = host_root_path(mount)
        try:
            u = psutil.disk_usage(path)
        except OSError:
            continue
        out.append(
            {
                "device": device,
                "mountpoint": mount,
                "fstype": fstype,
                "read_only": "ro" in opts.split(","),
                "total": u.total,
                "used": u.used,
                "free": u.free,
                "pct": u.percent,
            }
        )
    return out


def physical_disks() -> list[dict]:
    out = []
    base = sys_path("block")
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return out
    io = {}
    try:
        io = psutil.disk_io_counters(perdisk=True) or {}
    except (OSError, RuntimeError):
        pass
    for name in names:
        if name.startswith(("loop", "ram", "zram", "sr")):
            continue
        d = base / name
        size_sectors = read_text(d / "size")
        rotational = read_text(d / "queue" / "rotational")
        dm_name = read_text(d / "dm" / "name")
        md_level = read_text(d / "md" / "level")
        kind = "unknown"
        if dm_name:
            kind = "logical volume (device-mapper)"
        elif md_level:
            kind = f"software RAID ({md_level})"
        elif name.startswith("nvme"):
            kind = "NVMe SSD"
        elif rotational == "1":
            kind = "HDD (rotational)"
        elif rotational == "0":
            kind = "SSD / non-rotational"
        c = io.get(name)
        out.append(
            {
                "name": name,
                "type": kind,
                "model": read_text(d / "device" / "model"),
                "vendor": read_text(d / "device" / "vendor"),
                "serial": read_text(d / "device" / "serial"),
                "size_bytes": int(size_sectors) * 512 if size_sectors and size_sectors.isdigit() else None,
                "removable": read_text(d / "removable") == "1",
                "read_only": read_text(d / "ro") == "1",
                "state": read_text(d / "device" / "state"),
                "dm_name": dm_name,
                "partitions": sorted(p for p in os.listdir(d) if p.startswith(name)) if d.exists() else [],
                "read_bytes": c.read_bytes if c else None,
                "write_bytes": c.write_bytes if c else None,
                "read_count": c.read_count if c else None,
                "write_count": c.write_count if c else None,
            }
        )
    return out


def raid_status() -> dict:
    txt = read_text(proc_path("mdstat"))
    if not txt:
        return {"available": False, "arrays": []}
    arrays = []
    lines = txt.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^(md\d+)\s*:\s*(\w+)\s+(\S+)\s+(.*)$", line)
        if m:
            status_line = lines[i + 1].strip() if i + 1 < len(lines) else ""
            health = re.search(r"\[([U_]+)\]", status_line)
            arrays.append(
                {
                    "name": m.group(1),
                    "state": m.group(2),
                    "level": m.group(3),
                    "members": m.group(4).split(),
                    "status": status_line,
                    "degraded": bool(health and "_" in health.group(1)),
                }
            )
    return {"available": True, "arrays": arrays}


def storage_health_note() -> str:
    return (
        "SMART health data is not collected: it requires smartmontools and raw block-device access, "
        "which NexTrace does not request by default. Device state is read from /sys/block where exposed."
    )


PROC_ATTRS = ["pid", "name", "username", "status", "create_time", "cpu_percent", "memory_percent", "memory_info", "cmdline", "num_threads"]


def processes(limit: int = 500, include_cmdline: bool = True) -> list[dict]:
    out = []
    for p in psutil.process_iter(PROC_ATTRS):
        info = p.info
        cmd = info.get("cmdline") or []
        summary = " ".join(cmd)[:200] if include_cmdline else None
        out.append(
            {
                "pid": info["pid"],
                "name": info.get("name"),
                "user": info.get("username"),
                "state": info.get("status"),
                "start_time": datetime.fromtimestamp(info["create_time"], timezone.utc).isoformat() if info.get("create_time") else None,
                "cpu_pct": info.get("cpu_percent"),
                "mem_pct": round(info["memory_percent"], 2) if info.get("memory_percent") is not None else None,
                "rss": info["memory_info"].rss if info.get("memory_info") else None,
                "threads": info.get("num_threads"),
                "command": summary,
            }
        )
    out.sort(key=lambda r: (r["cpu_pct"] or 0, r["mem_pct"] or 0), reverse=True)
    return out[:limit]


def prime_cpu_percent() -> None:
    psutil.cpu_percent(interval=None)
    for p in psutil.process_iter():
        try:
            p.cpu_percent(None)
        except (psutil.Error, OSError):
            pass


TCP_STATES = {
    "LISTEN": "LISTEN", "ESTABLISHED": "ESTABLISHED", "TIME_WAIT": "TIME_WAIT", "CLOSE_WAIT": "CLOSE_WAIT",
    "SYN_SENT": "SYN_SENT", "SYN_RECV": "SYN_RECV", "FIN_WAIT1": "FIN_WAIT1", "FIN_WAIT2": "FIN_WAIT2",
    "LAST_ACK": "LAST_ACK", "CLOSING": "CLOSING", "CLOSE": "CLOSE", "NONE": "NONE",
}


def connections(include_process: bool) -> list[dict]:
    out = []
    names: dict[int, str] = {}
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return []
    for c in conns:
        proto = "tcp" if c.type == socket.SOCK_STREAM else "udp"
        fam = "ipv4" if c.family == socket.AF_INET else "ipv6"
        pname = None
        if include_process and c.pid:
            if c.pid not in names:
                try:
                    names[c.pid] = psutil.Process(c.pid).name()
                except psutil.Error:
                    names[c.pid] = None
            pname = names[c.pid]
        out.append(
            {
                "protocol": proto,
                "family": fam,
                "local_ip": c.laddr.ip if c.laddr else None,
                "local_port": c.laddr.port if c.laddr else None,
                "remote_ip": c.raddr.ip if c.raddr else None,
                "remote_port": c.raddr.port if c.raddr else None,
                "state": TCP_STATES.get(c.status, c.status) if proto == "tcp" else (c.status if c.status != "NONE" else "-"),
                "pid": c.pid if include_process else None,
                "process": pname,
            }
        )
    return out
