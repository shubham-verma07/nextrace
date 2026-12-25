"""Metric collectors: monitoring-host system metrics, host interfaces, SNMP interfaces.

Rates are computed from counter deltas between consecutive polls, so the first
poll of an interface only stores a baseline. Counter wraps (32-bit) and resets
(reboots) are handled explicitly; a reset never produces a fake traffic spike.
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone

import psutil
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import (
    Device,
    Interface,
    SNMPCredential,
    SNMPMacEntry,
    SNMPMetric,
    SNMPNeighbor,
    SNMPVlan,
    SystemMetric,
    TrafficHourly,
    TrafficSample,
)
from . import netinfo, snmp, sysinfo
from .alerting import emit_event, raise_alert, resolve_alert, rule_threshold
from .proc import monitoring_scope

log = logging.getLogger("nextrace.collectors")

HYSTERESIS = 5.0  # percent below threshold before a resource alert resolves


def _delta(new: int | None, old: int | None, bits: int) -> int | None:
    if new is None or old is None:
        return None
    if new >= old:
        return new - old
    if bits == 32 and old > 2**31:
        return new + 2**32 - old  # 32-bit wrap
    return None  # counter reset


# --------------------------------------------------------------------------- system metrics
class SystemCollector:
    def __init__(self) -> None:
        self._disk = None
        self._net = None
        self._t = None
        sysinfo.prime_cpu_percent()

    async def collect(self, db: AsyncSession, monitored_mounts: list[str]) -> SystemMetric:
        now = datetime.now(timezone.utc)
        t = time.monotonic()
        cpu = psutil.cpu_percent(interval=None)
        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
        load = sysinfo.load_avg()
        try:
            disk = psutil.disk_io_counters()
        except (OSError, RuntimeError):
            disk = None
        net = psutil.net_io_counters(pernic=True)
        net_tot = [0, 0]
        for name, c in net.items():
            if name == "lo" or name.startswith("veth"):
                continue
            net_tot[0] += c.bytes_recv
            net_tot[1] += c.bytes_sent
        fs = sysinfo.filesystems()
        disks = {f["mountpoint"]: f["pct"] for f in fs if not monitored_mounts or f["mountpoint"] in monitored_mounts}
        m = SystemMetric(
            ts=now, scope=monitoring_scope(), cpu_pct=cpu,
            load1=load[0] if load else None, load5=load[1] if load else None, load15=load[2] if load else None,
            mem_total=vm.total, mem_used=vm.total - vm.available, mem_pct=vm.percent,
            swap_total=sw.total, swap_used=sw.used, swap_pct=sw.percent,
            disk_pct=max(disks.values()) if disks else None, disks=disks,
        )
        if self._t is not None:
            dt = t - self._t
            if disk is not None and self._disk is not None and dt > 0:
                m.disk_read_bps = max(0, disk.read_bytes - self._disk.read_bytes) / dt
                m.disk_write_bps = max(0, disk.write_bytes - self._disk.write_bytes) / dt
                m.disk_read_iops = max(0, disk.read_count - self._disk.read_count) / dt
                m.disk_write_iops = max(0, disk.write_count - self._disk.write_count) / dt
            if self._net is not None and dt > 0:
                m.net_rx_bps = max(0, net_tot[0] - self._net[0]) * 8 / dt
                m.net_tx_bps = max(0, net_tot[1] - self._net[1]) * 8 / dt
        self._disk, self._net, self._t = disk, net_tot, t
        db.add(m)
        await self._alerts(db, m)
        return m

    async def _alerts(self, db: AsyncSession, m: SystemMetric) -> None:
        checks = [("high_cpu", "cpu", m.cpu_pct, "CPU"), ("high_memory", "memory", m.mem_pct, "Memory"),
                  ("high_swap", "swap", m.swap_pct if m.swap_total else None, "Swap")]
        for rtype, key, value, label in checks:
            thr = await rule_threshold(db, rtype)
            if thr is None or value is None:
                continue
            dk = f"system:{key}"
            if value >= thr:
                a = await raise_alert(db, rtype, dk, f"{label} usage high on monitoring host",
                                      f"{label} utilization is {value:.1f}% (threshold {thr:g}%)", details={"value": value})
                if a is not None and a.occurrences == 1:
                    await emit_event(db, "system_threshold", f"{label} utilization {value:.1f}% exceeds {thr:g}%", "warning",
                                     details={"metric": key, "value": value})
            elif value < thr - HYSTERESIS:
                await resolve_alert(db, dk)
        thr = await rule_threshold(db, "high_disk")
        if thr is not None:
            for mount, pct in (m.disks or {}).items():
                dk = f"system:disk:{mount}"
                if pct >= thr:
                    a = await raise_alert(db, "high_disk", dk, f"Disk {mount} almost full",
                                          f"Filesystem {mount} is {pct:.1f}% full (threshold {thr:g}%)", details={"mount": mount, "value": pct})
                    if a is not None and a.occurrences == 1:
                        await emit_event(db, "system_threshold", f"Disk {mount} utilization {pct:.1f}% exceeds {thr:g}%", "warning")
                elif pct < thr - HYSTERESIS:
                    await resolve_alert(db, dk)
        # disk I/O anomaly: current throughput far above the last hour's average
        factor = await rule_threshold(db, "disk_io_anomaly")
        if factor and m.disk_read_bps is not None:
            cur = (m.disk_read_bps or 0) + (m.disk_write_bps or 0)
            avg = (
                await db.execute(
                    select(func.avg(func.coalesce(SystemMetric.disk_read_bps, 0) + func.coalesce(SystemMetric.disk_write_bps, 0)))
                    .where(SystemMetric.ts > m.ts - timedelta(hours=1))
                )
            ).scalar()
            if avg and cur > 20 * 1024 * 1024 and cur > avg * factor:
                await raise_alert(db, "disk_io_anomaly", "system:diskio", "Disk I/O anomaly on monitoring host",
                                  f"Disk throughput {cur / 1048576:.1f} MiB/s is {cur / avg:.1f}x the 1-hour average")
            elif avg and cur < avg * 2:
                await resolve_alert(db, "system:diskio")


# --------------------------------------------------------------------------- interfaces (shared)
async def ingest_interface_sample(
    db: AsyncSession, iface: Interface, counters: dict, now: datetime, device_name: str
) -> TrafficSample | None:
    """Compute rates from counters, persist a TrafficSample and evaluate interface alerts."""
    prev = iface.last_counters or {}
    bits = counters.get("bits", 64)
    iface.last_counters = {**counters, "ts": now.timestamp()}
    iface.last_polled = now
    if not prev or "ts" not in prev:
        return None
    dt = now.timestamp() - prev["ts"]
    if dt <= 0:
        return None
    rx = _delta(counters.get("rx_bytes"), prev.get("rx_bytes"), bits)
    tx = _delta(counters.get("tx_bytes"), prev.get("tx_bytes"), bits)
    if rx is None or tx is None:
        return None  # counter reset; next sample re-baselines
    d = {k: _delta(counters.get(k), prev.get(k), 32) or 0 for k in ("rx_errors", "tx_errors", "rx_drops", "tx_drops")}
    rx_bps, tx_bps = rx * 8 / dt, tx * 8 / dt
    speed = iface.speed_override_bps or iface.speed_bps
    util_in = round(100 * rx_bps / speed, 2) if speed else None
    util_out = round(100 * tx_bps / speed, 2) if speed else None
    sample = TrafficSample(
        interface_id=iface.id, ts=now, interval_s=dt, rx_bps=rx_bps, tx_bps=tx_bps, rx_bytes=rx, tx_bytes=tx,
        util_in_pct=util_in, util_out_pct=util_out, oper_status=iface.oper_status, **d,
    )
    db.add(sample)
    iface.rx_bps, iface.tx_bps = rx_bps, tx_bps
    if iface.monitored:
        await _interface_alerts(db, iface, sample, device_name)
    return sample


async def _interface_alerts(db: AsyncSession, iface: Interface, s: TrafficSample, device_name: str) -> None:
    label = f"{iface.name} on {device_name}"
    util = max(s.util_in_pct or 0, s.util_out_pct or 0) if (s.util_in_pct is not None) else None
    thr = iface.util_threshold_pct if iface.util_threshold_pct is not None else await rule_threshold(db, "high_bandwidth")
    if util is not None and thr and await rule_threshold(db, "high_bandwidth", 85) is not None:
        key = f"bw:{iface.id}"
        if util >= thr:
            a = await raise_alert(db, "high_bandwidth", key, f"High utilization on {label}",
                                  f"{label} utilization {util:.1f}% exceeds {thr:g}%", device_id=iface.device_id,
                                  interface_id=iface.id, details={"util_pct": util})
            if a is not None and a.occurrences == 1:
                await emit_event(db, "traffic_threshold", f"{label} utilization {util:.1f}% exceeds {thr:g}%", "warning",
                                 device_id=iface.device_id, interface_id=iface.id)
        elif util < thr - HYSTERESIS:
            await resolve_alert(db, key)
    # errors / drops per interval
    err_thr = await rule_threshold(db, "interface_errors")
    errs = s.rx_errors + s.tx_errors
    if err_thr is not None:
        key = f"iferr:{iface.id}"
        if errs >= err_thr:
            await raise_alert(db, "interface_errors", key, f"Errors on {label}", f"{errs} errors in the last {s.interval_s:.0f}s on {label}",
                              device_id=iface.device_id, interface_id=iface.id, details={"errors": errs})
        elif errs == 0:
            await resolve_alert(db, key)
    drop_thr = await rule_threshold(db, "interface_drops")
    drops = s.rx_drops + s.tx_drops
    if drop_thr is not None:
        key = f"ifdrop:{iface.id}"
        if drops >= drop_thr:
            await raise_alert(db, "interface_drops", key, f"Drops on {label}", f"{drops} dropped packets in the last {s.interval_s:.0f}s on {label}",
                              device_id=iface.device_id, interface_id=iface.id, details={"drops": drops})
        elif drops == 0:
            await resolve_alert(db, key)
    # spike: compare with the previous hour average (needs a baseline > 1 Mbps to avoid noise)
    factor = await rule_threshold(db, "traffic_spike")
    if factor:
        base = (
            await db.execute(
                select(func.avg(TrafficSample.rx_bps + TrafficSample.tx_bps), func.count())
                .where(TrafficSample.interface_id == iface.id, TrafficSample.ts > s.ts - timedelta(hours=1), TrafficSample.ts < s.ts)
            )
        ).one()
        avg, n = base
        total = s.rx_bps + s.tx_bps
        key = f"spike:{iface.id}"
        if avg and n >= 10 and avg > 1_000_000 and total > avg * factor:
            a = await raise_alert(db, "traffic_spike", key, f"Traffic spike on {label}",
                                  f"{label} traffic {total / 1e6:.1f} Mbps is {total / avg:.1f}x the 1-hour average",
                                  device_id=iface.device_id, interface_id=iface.id, details={"bps": total, "avg_bps": avg})
            if a is not None and a.occurrences == 1:
                await emit_event(db, "bandwidth_spike", f"Traffic spike on {label}: {total / 1e6:.1f} Mbps ({total / avg:.1f}x avg)",
                                 "warning", device_id=iface.device_id, interface_id=iface.id)
        elif avg and total < avg * 1.5:
            await resolve_alert(db, key)


async def _status_change(db: AsyncSession, iface: Interface, new_status: str | None, now: datetime, device_name: str) -> None:
    old = iface.oper_status
    iface.oper_status = new_status
    if old is None or old == new_status:
        return
    iface.last_status_change = now
    label = f"{iface.name} on {device_name}"
    if new_status in ("down", "lowerlayerdown", "lowerLayerDown") and old == "up":
        await emit_event(db, "interface_down", f"Interface {label} went down", "warning", device_id=iface.device_id, interface_id=iface.id)
        if iface.monitored and (iface.admin_status in (None, "up")):
            await raise_alert(db, "interface_down", f"ifdown:{iface.id}", f"Interface {label} down",
                              f"Interface {label} changed state from {old} to {new_status}", device_id=iface.device_id, interface_id=iface.id)
    elif new_status == "up":
        await emit_event(db, "interface_up", f"Interface {label} is up", "info", device_id=iface.device_id, interface_id=iface.id)
        await resolve_alert(db, f"ifdown:{iface.id}")


# --------------------------------------------------------------------------- host interfaces
async def collect_host_interfaces(db: AsyncSession) -> int:
    now = datetime.now(timezone.utc)
    ifs = await netinfo.list_interfaces()
    existing = {i.name: i for i in (await db.execute(select(Interface).where(Interface.source == "host"))).scalars()}
    host = sysinfo.socket.gethostname()
    n = 0
    for info in ifs:
        if info["rx_bytes"] is None:
            continue
        iface = existing.get(info["name"])
        if iface is None:
            # Docker veths churn constantly; keep them, but unmonitored by default
            default_monitored = info["type"] not in ("loopback",) and not info["name"].startswith("veth")
            iface = Interface(source="host", device_id=None, name=info["name"], monitored=default_monitored,
                              util_threshold_pct=None)
            db.add(iface)
            await db.flush()
        iface.if_index = info["index"]
        iface.if_type = info["type"]
        iface.mac = info["mac"]
        iface.mtu = info["mtu"]
        iface.speed_bps = info["speed_mbps"] * 1_000_000 if info["speed_mbps"] else None
        iface.admin_status = "up" if info["admin_up"] else "down"
        iface.description = ", ".join(a["address"] + "/" + str(a["prefixlen"]) for a in info["ipv4"]) or None
        await _status_change(db, iface, info["status"] if info["status"] != "unknown" else ("up" if info["admin_up"] else "down"),
                             now, f"monitoring host {host}")
        counters = {k: info[k] for k in ("rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_drops", "tx_drops")}
        counters["bits"] = 64
        await ingest_interface_sample(db, iface, counters, now, f"monitoring host {host}")
        n += 1
    return n


# --------------------------------------------------------------------------- SNMP polling
async def poll_snmp_device(db: AsyncSession, device: Device) -> dict:
    now = datetime.now(timezone.utc)
    cred = await db.get(SNMPCredential, device.snmp_credential_id) if device.snmp_credential_id else None
    if cred is None:
        device.snmp_last_error = "No SNMP credential assigned"
        return {"error": device.snmp_last_error}
    auth = snmp.SNMPAuth.from_credential(cred)
    try:
        info = await snmp.system_info(device.ip, auth)
    except Exception as e:  # noqa: BLE001
        device.snmp_last_error = f"SNMP unreachable: {e}"[:255]
        device.snmp_last_poll = now
        device.snmp_failures = (device.snmp_failures or 0) + 1
        threshold = await rule_threshold(db, "snmp_unavailable", 2.0) or 2
        if device.snmp_failures >= threshold:
            if device.snmp_failures == int(threshold):
                await emit_event(db, "snmp_unavailable", f"SNMP on {device.name} is not answering", "warning", device_id=device.id,
                                 details={"error": device.snmp_last_error})
            await raise_alert(db, "snmp_unavailable", f"snmp:{device.id}", f"SNMP unavailable on {device.name}",
                              f"{device.name} ({device.ip}) has not answered {device.snmp_failures} consecutive SNMP polls: "
                              f"{device.snmp_last_error}. ICMP/heartbeat status is tracked separately.", device_id=device.id)
        return {"error": device.snmp_last_error}
    if device.snmp_failures:
        await resolve_alert(db, f"snmp:{device.id}", note="SNMP answering again")
    device.snmp_failures = 0
    prev_info = device.snmp_info or {}
    prev_uptime = prev_info.get("uptime_s")
    device.snmp_info = {k: v for k, v in info.items() if not isinstance(v, bytes)}
    device.snmp_last_poll = now
    device.snmp_last_error = None
    if info.get("vendor") and not device.vendor:
        device.vendor = info["vendor"]
    if info.get("model"):
        device.model = info["model"]
    if prev_uptime and info.get("uptime_s") and info["uptime_s"] < prev_uptime:
        await emit_event(db, "device_rebooted", f"{device.name} rebooted (SNMP uptime reset)", "warning", device_id=device.id)
    ifs = await snmp.interfaces(device.ip, auth)
    existing = {i.if_index: i for i in (await db.execute(select(Interface).where(Interface.source == "snmp", Interface.device_id == device.id))).scalars()}
    names = {}
    for info_if in ifs:
        iface = existing.get(info_if["if_index"])
        if iface is None:
            iface = Interface(source="snmp", device_id=device.id, name=info_if["name"], if_index=info_if["if_index"],
                              monitored=info_if["type"] not in ("loopback",), util_threshold_pct=None)
            db.add(iface)
            await db.flush()
        iface.name = info_if["name"]
        iface.description = info_if["description"]
        iface.alias = info_if["alias"]
        iface.if_type = info_if["type"]
        iface.mac = info_if["mac"]
        iface.mtu = info_if["mtu"]
        iface.speed_bps = info_if["speed_bps"]
        iface.admin_status = info_if["admin_status"]
        names[info_if["if_index"]] = info_if["name"]
        await _status_change(db, iface, info_if["oper_status"], now, device.name)
        await ingest_interface_sample(db, iface, info_if["counters"], now, device.name)
    # MAC address table and LLDP/CDP neighbors are replaced on each poll (current state)
    try:
        macs = await snmp.mac_table(device.ip, auth, names)
        await db.execute(delete(SNMPMacEntry).where(SNMPMacEntry.device_id == device.id))
        for m in macs[:20000]:
            db.add(SNMPMacEntry(device_id=device.id, mac=m["mac"], vlan=m["vlan"], bridge_port=m["bridge_port"],
                                if_index=m["if_index"], if_name=m["if_name"], entry_status=m["status"], seen_at=now))
    except Exception as e:  # noqa: BLE001
        log.info("MAC table not available on %s: %s", device.ip, e)
        macs = []
    neighbors = []
    try:
        neighbors = await snmp.lldp_neighbors(device.ip, auth) + await snmp.cdp_neighbors(device.ip, auth, names)
        await db.execute(delete(SNMPNeighbor).where(SNMPNeighbor.device_id == device.id))
        for nb in neighbors:
            db.add(SNMPNeighbor(device_id=device.id, seen_at=now, **nb))
    except Exception as e:  # noqa: BLE001
        log.info("Neighbor tables not available on %s: %s", device.ip, e)
    extra: dict = {}
    # CPU / memory (only what the device exposes)
    try:
        res = await snmp.resources(device.ip, auth)
        extra["resources"] = res
        if res["cpu_pct"] is not None or res["mem_total"] is not None:
            db.add(SNMPMetric(device_id=device.id, ts=now, cpu_pct=res["cpu_pct"], mem_total=res["mem_total"],
                              mem_used=res["mem_used"], mem_pct=res["mem_pct"], source=res["source"]))
            await _snmp_resource_alerts(db, device, res)
    except Exception as e:  # noqa: BLE001
        log.info("Resource MIBs not available on %s: %s", device.ip, e)
    # VLANs and access VLAN per port
    vlan_list: list = []
    try:
        vlan_list, port_vlans = await snmp.vlans(device.ip, auth, names)
        extra["port_vlans"] = port_vlans
        await db.execute(delete(SNMPVlan).where(SNMPVlan.device_id == device.id))
        for v in vlan_list[:4096]:
            db.add(SNMPVlan(device_id=device.id, seen_at=now, **v))
    except Exception as e:  # noqa: BLE001
        log.info("VLAN tables not available on %s: %s", device.ip, e)
    try:
        extra["ip_addresses"] = await snmp.ip_addresses(device.ip, auth)
    except Exception as e:  # noqa: BLE001
        log.info("ipAddrTable not available on %s: %s", device.ip, e)
    device.snmp_info = {**device.snmp_info, **extra}
    try:
        from . import fingerprint

        await fingerprint.gather_and_apply(db, [device.ip], {device.ip: {"snmp": device.snmp_info}})
    except Exception:  # noqa: BLE001
        log.exception("fingerprint refresh failed for %s", device.ip)
    return {"interfaces": len(ifs), "mac_entries": len(macs), "neighbors": len(neighbors), "vlans": len(vlan_list),
            "resources": extra.get("resources")}


async def _snmp_resource_alerts(db: AsyncSession, device: Device, res: dict) -> None:
    for kind, key, value in (("high_cpu", "cpu_pct", res.get("cpu_pct")), ("high_memory", "mem_pct", res.get("mem_pct"))):
        if value is None:
            continue
        thr = await rule_threshold(db, kind, 90.0)
        dedup = f"snmp_{kind}:{device.id}"
        if thr is not None and value >= thr:
            label = "CPU" if kind == "high_cpu" else "Memory"
            await raise_alert(db, kind, dedup, f"High {label.lower()} on {device.name}: {value:.0f}%",
                              f"{label} utilization on {device.name} ({device.ip}) is {value:.1f}% (threshold {thr:.0f}%), from SNMP.",
                              device_id=device.id, details={key: value})
        elif thr is not None and value < thr - HYSTERESIS:
            await resolve_alert(db, dedup)


async def traffic_series(db: AsyncSession, interface_ids: list[int], start: datetime, end: datetime, points: int = 600) -> dict:
    from sqlalchemy import text

    from .heartbeat import bucket_seconds

    bucket = bucket_seconds(start, end, points)
    out: dict[int, list] = {i: [] for i in interface_ids}
    raw_min = (
        await db.execute(select(func.min(TrafficSample.ts)).where(TrafficSample.interface_id.in_(interface_ids)))
    ).scalar()
    if bucket >= 3600 and raw_min and start < raw_min:
        rows = (
            await db.execute(
                select(TrafficHourly).where(TrafficHourly.interface_id.in_(interface_ids),
                                            TrafficHourly.hour.between(start, raw_min)).order_by(TrafficHourly.hour)
            )
        ).scalars().all()
        for h in rows:
            out[h.interface_id].append({"ts": h.hour, "rx_bps": h.rx_bps_avg, "tx_bps": h.tx_bps_avg, "rx_max": h.rx_bps_max,
                                        "tx_max": h.tx_bps_max, "util_pct": h.util_max_pct, "errors": h.errors, "drops": h.drops,
                                        "rx_bytes": h.rx_bytes, "tx_bytes": h.tx_bytes})
    rows = (
        await db.execute(
            text(
                """
                SELECT interface_id, date_bin(make_interval(secs => :b), ts, TIMESTAMPTZ '2000-01-01') AS bucket,
                  avg(rx_bps), avg(tx_bps), max(rx_bps), max(tx_bps),
                  max(greatest(coalesce(util_in_pct,0), coalesce(util_out_pct,0))),
                  sum(rx_errors + tx_errors), sum(rx_drops + tx_drops), sum(rx_bytes), sum(tx_bytes),
                  bool_or(util_in_pct IS NOT NULL)
                FROM traffic_samples WHERE interface_id = ANY(:ids) AND ts BETWEEN :s AND :e
                GROUP BY 1, 2 ORDER BY 2
                """
            ),
            {"b": bucket, "ids": interface_ids, "s": start, "e": end},
        )
    ).all()
    for r in rows:
        out[r[0]].append({"ts": r[1], "rx_bps": r[2], "tx_bps": r[3], "rx_max": r[4], "tx_max": r[5],
                          "util_pct": r[6] if r[11] else None, "errors": r[7], "drops": r[8], "rx_bytes": r[9], "tx_bytes": r[10]})
    return {"bucket_s": bucket, "series": out}
