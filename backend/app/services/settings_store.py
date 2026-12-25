"""Typed, validated runtime settings stored in the `settings` table."""
from __future__ import annotations

import copy

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Setting

DEFAULTS: dict[str, dict] = {
    "monitoring": {
        "system_interval_s": 15,
        "interface_interval_s": 30,
        "default_heartbeat_interval_s": 60,
        "min_heartbeat_interval_s": 10,
        "max_concurrent_checks": 32,
        "gap_factor": 2.5,  # a gap is a pause > gap_factor * interval between samples
        "monitored_mounts": [],  # empty = all real filesystems
        "gateway_device_id": None,
        "neighbor_interval_s": 60,
        "topology_interval_s": 300,
    },
    "retention": {
        "raw_days": 7,
        "hourly_days": 365,
        "events_days": 90,
        "alerts_days": 180,
        "diagnostics_days": 30,
        "discovery_days": 30,
        "audit_days": 365,
        "flows_days": 7,
        "port_scan_days": 180,
        "neighbor_days": 90,
        # endpoint agent telemetry (Part 11 retention policy)
        "endpoint_raw_days": 7,      # raw interface, category and application samples
        "endpoint_1m_days": 30,
        "endpoint_5m_days": 90,
        "endpoint_1h_days": 365,
        "endpoint_1d_days": 730,
        "endpoint_events_days": 90,  # agent audit events
    },
    "discovery": {
        "allow_public": False,
        "max_hosts": 4096,
        "concurrency": 64,
        "rate_per_s": 100,
        "default_methods": ["arp", "icmp", "dns", "mdns", "tcp", "dhcp"],
        "tcp_ports": [22, 23, 53, 80, 443, 445, 515, 631, 3389, 5000, 8080, 8443, 9100, 161],
        "snmp_credential_ids": [],
        "nmap_enabled": True,
        "auto_import": False,  # also enable heartbeat monitoring on newly discovered devices
        "mark_offline_after_scans": 2,  # consecutive missed scans before an address is offline ...
        "offline_after_minutes": 30,  # ... and only once it has not been seen for this long
        "inventory_sync": True,  # every discovered endpoint appears in Device Inventory (status tracked by discovery)
        "auto_scan_enabled": True,  # scan the monitoring host's LAN subnet automatically
        "auto_scan_interval_minutes": 15,  # incremental scans
        "full_scan_interval_hours": 6,  # full subnet rediscovery
        "scan_timeout_s": 900,
        "scan_retries": 1,
        "lan_interface": "",  # empty = auto-detect (default-route interface, never a Docker bridge)
        "passive_listen": True,  # learn hostnames from DHCP broadcasts and neighbors from LLDP frames (needs CAP_NET_RAW)
        "new_device_hours": 24,  # "new device" window for inventory filters and the dashboard
    },
    "diagnostics": {
        "allow_public": True,
        "max_ping_count": 20,
        "max_traceroute_hops": 30,
        "tcp_check_role": "operator",
        "rate_limit_per_minute": 30,
        "max_live_ping_count": 600,
        "max_mtr_cycles": 120,
        "wol_role": "operator",
    },
    "portscan": {
        "allow_public": False,
        "allow_unlisted_private": False,
        "allow_loopback": False,
        "max_ports": 10000,
        "concurrency": 64,
        "rate_per_s": 200,
        "timeout_ms": 1000,
        "retries": 0,
        "nmap_service_detection": True,
        "os_detection_allowed": False,
        "max_concurrent_scans": 2,
        "default_profile": "common",
    },
    "flows": {
        "enabled": False,
        "bind_address": "0.0.0.0",
        "netflow_port": 2055,
        "sflow_port": 6343,
        "allowed_exporters": [],  # empty = accept any exporter; otherwise IPs/CIDRs whose datagrams are accepted
    },
    "agents": {
        # Delivered to every agent with its configuration; changing one bumps the config version.
        "interface_interval_s": 5,
        "app_interval_s": 5,
        "heartbeat_interval_s": 30,
        "inventory_interval_s": 300,
        "process_interval_s": 60,
        "upload_interval_s": 30,        # how often buffered samples are uploaded while traffic flows
        "idle_upload_interval_s": 120,  # adaptive reporting: slower uploads while the endpoint is idle
        "idle_threshold_bps": 8000,
        "buffer_max_mb": 64,            # bounded local buffer; oldest batches are dropped (and counted) when full
        "offline_after_s": 120,         # no heartbeat for this long = agent offline
        "credential_rotation_days": 30,
        "token_ttl_hours": 24,
        "require_https": True,          # refuse agent traffic that did not arrive over HTTPS (set false only for dev)
        "collect_apps": True,
        "lan_subnets": [],              # extra routed private ranges to count as LAN (connected subnets are automatic)
        "updates_enabled": False,       # offer signed updates to agents
        "target_version": "",
        "report_timezone": "UTC",       # day/month boundaries for usage reports, e.g. Asia/Kolkata
    },
    "security": {
        "viewer_can_see_processes": False,
        "viewer_can_see_connections": False,
        "max_failed_logins": 5,
        "lockout_minutes": 15,
    },
}

LIMITS = {
    ("monitoring", "system_interval_s"): (5, 3600),
    ("monitoring", "interface_interval_s"): (10, 3600),
    ("monitoring", "default_heartbeat_interval_s"): (10, 86400),
    ("monitoring", "min_heartbeat_interval_s"): (5, 3600),
    ("monitoring", "max_concurrent_checks"): (1, 256),
    ("monitoring", "gap_factor"): (1.5, 10),
    ("retention", "raw_days"): (1, 90),
    ("retention", "hourly_days"): (7, 1825),
    ("retention", "events_days"): (1, 1825),
    ("retention", "alerts_days"): (1, 1825),
    ("retention", "diagnostics_days"): (1, 365),
    ("retention", "discovery_days"): (1, 365),
    ("retention", "audit_days"): (30, 3650),
    ("discovery", "max_hosts"): (16, 65536),
    ("discovery", "concurrency"): (1, 256),
    ("discovery", "rate_per_s"): (1, 1000),
    ("discovery", "mark_offline_after_scans"): (1, 20),
    ("discovery", "offline_after_minutes"): (0, 10080),
    ("discovery", "auto_scan_interval_minutes"): (5, 1440),
    ("discovery", "full_scan_interval_hours"): (1, 168),
    ("discovery", "scan_timeout_s"): (60, 7200),
    ("discovery", "scan_retries"): (0, 5),
    ("discovery", "new_device_hours"): (1, 720),
    ("diagnostics", "max_ping_count"): (1, 100),
    ("diagnostics", "max_traceroute_hops"): (1, 64),
    ("diagnostics", "rate_limit_per_minute"): (1, 600),
    ("diagnostics", "max_live_ping_count"): (10, 3600),
    ("diagnostics", "max_mtr_cycles"): (5, 1000),
    ("monitoring", "neighbor_interval_s"): (15, 3600),
    ("monitoring", "topology_interval_s"): (60, 86400),
    ("retention", "flows_days"): (1, 90),
    ("retention", "port_scan_days"): (7, 1825),
    ("retention", "neighbor_days"): (7, 1825),
    ("portscan", "max_ports"): (20, 65535),
    ("portscan", "concurrency"): (1, 512),
    ("portscan", "rate_per_s"): (1, 5000),
    ("portscan", "timeout_ms"): (100, 10000),
    ("portscan", "retries"): (0, 3),
    ("portscan", "max_concurrent_scans"): (1, 8),
    ("flows", "netflow_port"): (1024, 65535),
    ("flows", "sflow_port"): (1024, 65535),
    ("retention", "endpoint_raw_days"): (1, 90),
    ("retention", "endpoint_1m_days"): (1, 365),
    ("retention", "endpoint_5m_days"): (7, 730),
    ("retention", "endpoint_1h_days"): (30, 1825),
    ("retention", "endpoint_1d_days"): (90, 3650),
    ("retention", "endpoint_events_days"): (7, 1825),
    ("agents", "interface_interval_s"): (2, 60),
    ("agents", "app_interval_s"): (2, 60),
    ("agents", "heartbeat_interval_s"): (10, 300),
    ("agents", "inventory_interval_s"): (60, 3600),
    ("agents", "process_interval_s"): (10, 600),
    ("agents", "upload_interval_s"): (5, 300),
    ("agents", "idle_upload_interval_s"): (30, 900),
    ("agents", "idle_threshold_bps"): (0, 10_000_000),
    ("agents", "buffer_max_mb"): (4, 1024),
    ("agents", "offline_after_s"): (60, 3600),
    ("agents", "credential_rotation_days"): (1, 365),
    ("agents", "token_ttl_hours"): (1, 720),
    ("security", "max_failed_logins"): (3, 50),
    ("security", "lockout_minutes"): (1, 1440),
}


async def get_section(db: AsyncSession, section: str) -> dict:
    base = copy.deepcopy(DEFAULTS[section])
    row = (await db.execute(select(Setting).where(Setting.key == section))).scalar_one_or_none()
    if row:
        base.update({k: v for k, v in row.value.items() if k in base})
    return base


async def get_all(db: AsyncSession) -> dict:
    return {s: await get_section(db, s) for s in DEFAULTS}


def validate_section(section: str, values: dict) -> dict:
    if section not in DEFAULTS:
        raise ValueError(f"Unknown settings section {section}")
    clean = {}
    for k, v in values.items():
        if k not in DEFAULTS[section]:
            raise ValueError(f"Unknown setting {section}.{k}")
        default = DEFAULTS[section][k]
        if isinstance(default, bool):
            if not isinstance(v, bool):
                raise ValueError(f"{section}.{k} must be a boolean")
        elif isinstance(default, (int, float)) and not isinstance(default, bool):
            if not isinstance(v, (int, float)) or isinstance(v, bool):
                raise ValueError(f"{section}.{k} must be a number")
            lo, hi = LIMITS.get((section, k), (None, None))
            if lo is not None and not lo <= v <= hi:
                raise ValueError(f"{section}.{k} must be between {lo} and {hi}")
            v = int(v) if isinstance(default, int) else float(v)
        elif isinstance(default, list):
            if not isinstance(v, list):
                raise ValueError(f"{section}.{k} must be a list")
        elif k in ("tcp_check_role", "wol_role"):
            if v not in {"viewer", "operator", "admin"}:
                raise ValueError(f"{k} must be viewer, operator or admin")
        elif k == "default_profile":
            if v not in {"common", "extended", "full"}:
                raise ValueError("default_profile must be common, extended or full")
        elif k == "bind_address":
            import ipaddress

            try:
                ipaddress.ip_address(v)
            except (ValueError, TypeError) as e:
                raise ValueError("bind_address must be an IP address") from e
        elif k == "lan_interface":
            import re

            if not isinstance(v, str) or (v and not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,15}", v)):
                raise ValueError("lan_interface must be an interface name (e.g. eth0) or empty for auto-detect")
        elif k == "report_timezone":
            from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

            try:
                ZoneInfo(str(v))
            except (ZoneInfoNotFoundError, ValueError) as e:
                raise ValueError("report_timezone must be an IANA time zone such as Asia/Kolkata or UTC") from e
        elif k == "target_version":
            import re

            if not isinstance(v, str) or (v and not re.fullmatch(r"\d+\.\d+\.\d+([-+][0-9A-Za-z.-]{1,32})?", v)):
                raise ValueError("target_version must be a version like 1.0.1, or empty")
        elif k == "gateway_device_id":
            if v is not None and not isinstance(v, int):
                raise ValueError("gateway_device_id must be an integer or null")
        clean[k] = v
    if section == "flows" and "allowed_exporters" in clean:
        import ipaddress

        nets = clean["allowed_exporters"]
        if len(nets) > 64:
            raise ValueError("allowed_exporters accepts at most 64 entries")
        for n in nets:
            try:
                ipaddress.ip_network(str(n), strict=False)
            except ValueError as e:
                raise ValueError(f"allowed_exporters: {n!r} is not an IP address or CIDR") from e
    if section == "agents" and "lan_subnets" in clean:
        import ipaddress

        if len(clean["lan_subnets"]) > 64:
            raise ValueError("lan_subnets accepts at most 64 entries")
        for n in clean["lan_subnets"]:
            try:
                ipaddress.ip_network(str(n), strict=False)
            except ValueError as e:
                raise ValueError(f"lan_subnets: {n!r} is not a CIDR") from e
    if section == "discovery" and "tcp_ports" in clean:
        ports = clean["tcp_ports"]
        if len(ports) > 50 or not all(isinstance(p, int) and 1 <= p <= 65535 for p in ports):
            raise ValueError("tcp_ports must be up to 50 ports between 1 and 65535")
    if section == "discovery" and "default_methods" in clean:
        allowed = {"arp", "icmp", "dns", "mdns", "tcp", "nmap", "snmp", "dhcp"}
        if not set(clean["default_methods"]) <= allowed:
            raise ValueError(f"default_methods must be a subset of {sorted(allowed)}")
    return clean


async def update_section(db: AsyncSession, section: str, values: dict) -> dict:
    clean = validate_section(section, values)
    row = (await db.execute(select(Setting).where(Setting.key == section))).scalar_one_or_none()
    if row:
        merged = dict(row.value)
        merged.update(clean)
        row.value = merged
    else:
        db.add(Setting(key=section, value=clean))
    await db.flush()
    return await get_section(db, section)
