"""NexTrace monitoring worker.

Runs all scheduled monitoring jobs in one asyncio process:
heartbeat checks, system metrics, host interface counters, SNMP polling,
discovery scans (queued + scheduled), notification delivery, rollups and retention.

Each job records its health in `worker_status`; the API watchdog raises a
"monitoring host failure" alert when a job stops reporting, so worker problems
are never mistaken for device outages.
"""
from __future__ import annotations

import asyncio
import logging
import os
import signal
import threading
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from ..config import get_settings
from ..db import dispose_engine, sessionmaker
from ..models import Device, DiscoveryScan, PassiveObservation, PortScan, ServiceRecord, Setting, Subnet, WorkerStatus
from ..services import (
    alerting, collectors, discovery, discovery_health, dnsmon, endpoint, flows, heartbeat, neighbors, netinfo, passive, portscan, retention, topology,
)
from ..services.proc import configure_psutil
from ..services.settings_store import get_section

log = logging.getLogger("nextrace.worker")


async def record(job: str, ok: bool, duration_ms: float, error: str | None = None) -> None:
    now = datetime.now(timezone.utc)
    values = {"job": job, "last_run": now, "last_duration_ms": duration_ms, "runs": 1, "failures": 0 if ok else 1}
    if ok:
        values["last_success"] = now
    else:
        values["last_error"] = (error or "")[:2000]
        values["last_error_at"] = now
    stmt = insert(WorkerStatus).values(**values)
    upd = {"last_run": now, "last_duration_ms": duration_ms, "runs": WorkerStatus.runs + 1}
    if ok:
        upd["last_success"] = now
    else:
        upd.update(last_error=values["last_error"], last_error_at=now, failures=WorkerStatus.failures + 1)
    async with sessionmaker()() as db:
        await db.execute(stmt.on_conflict_do_update(index_elements=["job"], set_=upd))
        await db.commit()


async def periodic(job: str, interval_fn, fn, stop: asyncio.Event, initial_delay: float = 0) -> None:
    if initial_delay:
        try:
            await asyncio.wait_for(stop.wait(), initial_delay)
            return
        except asyncio.TimeoutError:
            pass
    while not stop.is_set():
        started = time.perf_counter()
        try:
            await fn()
            await record(job, True, (time.perf_counter() - started) * 1000)
        except Exception as e:  # noqa: BLE001
            log.exception("job %s failed", job)
            try:
                await record(job, False, (time.perf_counter() - started) * 1000, f"{type(e).__name__}: {e}")
            except Exception:  # noqa: BLE001
                log.exception("could not record job failure")
        try:
            interval = await interval_fn() if asyncio.iscoroutinefunction(interval_fn) else interval_fn()
        except Exception:  # noqa: BLE001
            interval = 60
        try:
            await asyncio.wait_for(stop.wait(), max(1.0, interval))
        except asyncio.TimeoutError:
            pass


class Worker:
    def __init__(self) -> None:
        self.sf = sessionmaker()
        self.system = collectors.SystemCollector()
        self.inflight: set[asyncio.Task] = set()
        self.scan_tasks: dict[int, asyncio.Task] = {}
        self._mon_cache: dict = {}
        self._mon_cache_at = 0.0
        self.port_tasks: dict[int, asyncio.Task] = {}
        self.flows = flows.FlowCollector(self.sf)
        self.passive: passive.PassiveListener | None = None
        self._passive_q: list[dict] = []
        self._passive_lock = threading.Lock()
        self._passive_error: str | None = None

    async def monitoring_cfg(self) -> dict:
        if time.monotonic() - self._mon_cache_at > 30:
            async with self.sf() as db:
                self._mon_cache = await get_section(db, "monitoring")
            self._mon_cache_at = time.monotonic()
        return self._mon_cache

    # ---------------------------------------------------------------- heartbeat
    async def heartbeat_tick(self) -> None:
        cfg = await self.monitoring_cfg()
        capacity = int(cfg["max_concurrent_checks"]) - len(self.inflight)
        if capacity <= 0:
            return
        async with self.sf() as db:
            devices = await heartbeat.schedule_due(db, capacity)
        for d in devices:
            t = asyncio.create_task(self._check_one(d.id))
            self.inflight.add(t)
            t.add_done_callback(self.inflight.discard)

    async def _check_one(self, device_id: int) -> None:
        async with self.sf() as db:
            device = await db.get(Device, device_id)
            if device is None or not device.monitor_enabled:
                return
            snapshot = Device(**{c.name: getattr(device, c.name) for c in Device.__table__.columns})
        res = await heartbeat.run_check(snapshot)
        async with self.sf() as db:
            device = await db.get(Device, device_id, with_for_update=True)
            if device is None:
                return
            await heartbeat.apply_result(db, device, res)
            await db.commit()

    # ---------------------------------------------------------------- collectors
    async def system_job(self) -> None:
        cfg = await self.monitoring_cfg()
        async with self.sf() as db:
            await self.system.collect(db, cfg.get("monitored_mounts") or [])
            await db.commit()

    async def interfaces_job(self) -> None:
        async with self.sf() as db:
            await collectors.collect_host_interfaces(db)
            await db.commit()

    async def snmp_job(self) -> None:
        now = datetime.now(timezone.utc)
        async with self.sf() as db:
            ids = (
                await db.execute(select(Device.id, Device.snmp_last_poll, Device.snmp_interval_s).where(
                    Device.snmp_enabled.is_(True), Device.ip.is_not(None), Device.inventory_only.is_(False),
                    Device.management_mode == "managed"))
            ).all()
        due = [i for i, last, iv in ids if last is None or (now - last).total_seconds() >= iv]
        sem = asyncio.Semaphore(8)

        async def poll(did: int) -> None:
            async with sem:
                async with self.sf() as db:
                    dev = await db.get(Device, did)
                    if dev is None:
                        return
                    try:
                        await asyncio.wait_for(collectors.poll_snmp_device(db, dev), 120)
                    except asyncio.TimeoutError:
                        dev.snmp_last_error = "SNMP poll timed out"
                        dev.snmp_last_poll = datetime.now(timezone.utc)
                    await db.commit()

        await asyncio.gather(*(poll(d) for d in due))

    # ---------------------------------------------------------------- discovery
    async def discovery_job(self) -> None:
        # queued scans -> run (max 2 concurrently)
        for sid, t in list(self.scan_tasks.items()):
            if t.done():
                self.scan_tasks.pop(sid)
        if len(self.scan_tasks) >= 2:
            return
        async with self.sf() as db:
            queued = (
                await db.execute(select(DiscoveryScan.id).where(DiscoveryScan.status == "queued").order_by(DiscoveryScan.id).limit(2))
            ).scalars().all()
            # recover scans orphaned by a worker restart
            stale = (
                await db.execute(select(DiscoveryScan).where(DiscoveryScan.status == "running"))
            ).scalars().all()
            for s in stale:
                if s.id not in self.scan_tasks:
                    s.status = "failed"
                    s.error = "Worker restarted while the scan was running"
                    s.finished_at = datetime.now(timezone.utc)
            # queued scans flagged for cancellation before they started
            for s in (await db.execute(select(DiscoveryScan).where(DiscoveryScan.status == "queued", DiscoveryScan.cancel_requested.is_(True)))).scalars():
                s.status = "cancelled"
                s.finished_at = datetime.now(timezone.utc)
            await db.commit()
        for sid in queued:
            if sid not in self.scan_tasks and len(self.scan_tasks) < 2:
                self.scan_tasks[sid] = asyncio.create_task(discovery.ScanRunner(sid, self.sf).run())

    async def discovery_schedule_job(self) -> None:
        now = datetime.now(timezone.utc)
        async with self.sf() as db:
            cfg = await get_section(db, "discovery")
            # automatic discovery of the monitoring host's physical LAN (incremental + periodic full rediscovery)
            lan = await netinfo.lan_context(cfg.get("lan_interface") or None)
            plan = await discovery.plan_auto_scan(db, cfg, lan, now)
            if plan:
                mode, sn = plan
                await discovery.create_scan(db, sn.cidr, sn.scan_methods or cfg["default_methods"], sn.id, "scheduler", mode=mode)
            subnets = (
                await db.execute(select(Subnet).where(Subnet.discovery_enabled.is_(True), Subnet.scan_interval_minutes.is_not(None)))
            ).scalars().all()
            for s in subnets:
                if s.last_scan_at and now - s.last_scan_at < timedelta(minutes=s.scan_interval_minutes):
                    continue
                await discovery.create_scan(db, s.cidr, s.scan_methods or cfg["default_methods"], s.id, "scheduler")
                s.last_scan_at = now  # prevents re-queueing until this scan finishes and updates it
            await db.commit()

    # ---------------------------------------------------------------- port scanner
    async def portscan_job(self) -> None:
        for sid, t in list(self.port_tasks.items()):
            if t.done():
                self.port_tasks.pop(sid)
        async with self.sf() as db:
            cfg = await get_section(db, "portscan")
            limit = int(cfg["max_concurrent_scans"])
            for s in (await db.execute(select(PortScan).where(PortScan.status == "running"))).scalars():
                if s.id not in self.port_tasks:
                    s.status, s.error, s.finished_at = "failed", "Worker restarted while the scan was running", datetime.now(timezone.utc)
            queued = (await db.execute(select(PortScan.id).where(PortScan.status == "queued").order_by(PortScan.id).limit(limit))).scalars().all()
            await db.commit()
        for sid in queued:
            if sid not in self.port_tasks and len(self.port_tasks) < limit:
                self.port_tasks[sid] = asyncio.create_task(portscan.PortScanRunner(sid, self.sf).run())

    async def portscan_schedule_job(self) -> None:
        now = datetime.now(timezone.utc)
        async with self.sf() as db:
            cfg = await get_section(db, "portscan")
            devs = (await db.execute(select(Device).where(Device.port_scan_interval_h.is_not(None), Device.excluded.is_(False),
                                                          Device.ip.is_not(None), Device.inventory_only.is_(False)))).scalars().all()
            for d in devs:
                if d.last_port_scan_at and now - d.last_port_scan_at < timedelta(hours=d.port_scan_interval_h):
                    continue
                try:
                    await portscan.create_scan(db, d.ip, d.port_scan_profile or cfg["default_profile"], None, True, "scheduler")
                except (portscan.ScopeError, ValueError) as e:
                    await alerting.emit_event(db, "port_scan_skipped", f"Scheduled port scan of {d.name} skipped: {e}", "warning", device_id=d.id)
                d.last_port_scan_at = now  # re-set by the scan itself when it completes
            await db.commit()

    # ---------------------------------------------------------------- LAN visibility
    async def discovery_health_job(self) -> None:
        """Record what the *worker* can see (it runs the scans), so the UI can explain missing devices."""
        async with self.sf() as db:
            cfg = await get_section(db, "discovery")
        report = await discovery_health.run(cfg.get("lan_interface") or None, active=True)
        report["passive"] = {"enabled": bool(cfg.get("passive_listen")), "running": bool(self.passive and self.passive.alive),
                             "interface": self.passive.iface if self.passive else None, "error": self._passive_error,
                             "counts": self.passive.counts if self.passive else None}
        async with self.sf() as db:
            stmt = insert(Setting).values(key="_discovery_health", value=report)
            await db.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": report}))
            await db.commit()

    def _on_passive(self, obs: dict) -> None:
        with self._passive_lock:
            if len(self._passive_q) < 5000:
                self._passive_q.append(obs)

    async def passive_job(self) -> None:
        async with self.sf() as db:
            cfg = await get_section(db, "discovery")
        lan = await netinfo.lan_context(cfg.get("lan_interface") or None)
        want = lan.get("interface") if cfg.get("passive_listen") and lan.get("network_mode") != "bridge" else None
        if self.passive and (self.passive.iface != want or not self.passive.alive):
            await asyncio.to_thread(self.passive.stop)
            self.passive = None
        if want and self.passive is None:
            lst = passive.PassiveListener(want, self._on_passive)
            if lst.start():
                self.passive, self._passive_error = lst, None
                log.info("passive DHCP/LLDP listener started on %s", want)
            else:
                if self._passive_error != lst.error:
                    log.warning("passive listener unavailable on %s: %s", want, lst.error)
                self._passive_error = lst.error
        with self._passive_lock:
            batch, self._passive_q = self._passive_q, []
        if batch:
            async with self.sf() as db:
                await store_passive(db, batch, want)
                await db.commit()

    # ---------------------------------------------------------------- intelligence
    async def neighbors_job(self) -> None:
        async with self.sf() as db:
            await neighbors.collect(db)
            await db.commit()

    async def topology_job(self) -> None:
        async with self.sf() as db:
            await topology.build(db)
            await db.commit()

    async def dns_job(self) -> None:
        async with self.sf() as db:
            await dnsmon.run_due(db)
            await db.commit()

    async def flows_job(self) -> None:
        async with self.sf() as db:
            cfg = await get_section(db, "flows")
        await self.flows.ensure(cfg)
        await self.flows.flush()
        status = {**self.flows.status(), "updated_at": datetime.now(timezone.utc).isoformat()}
        async with self.sf() as db:
            stmt = insert(Setting).values(key="_flows_runtime", value=status)
            await db.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": status}))
            await db.commit()

    async def tls_expiry_job(self) -> None:
        """Re-evaluate stored certificate expiry dates daily, so expiry alerts fire without a new scan."""
        now = datetime.now(timezone.utc)
        async with self.sf() as db:
            days_thr = await alerting.rule_threshold(db, "ssl_expiry", 14.0)
            for s in (await db.execute(select(ServiceRecord).where(ServiceRecord.state == "open", ServiceRecord.tls.is_not(None)))).scalars():
                na = (s.tls or {}).get("not_after")
                if not na:
                    continue
                try:
                    exp = datetime.fromisoformat(na)
                except ValueError:
                    continue
                left = round((exp - now).total_seconds() / 86400, 1)
                s.tls = {**s.tls, "days_left": left}
                key = f"ssl_expiry:{s.ip}:{s.port}"
                if days_thr is not None and left <= days_thr:
                    await alerting.raise_alert(db, "ssl_expiry", key, f"TLS certificate on {s.ip}:{s.port} " +
                                               (f"expires in {left:.0f} days" if left >= 0 else "has expired"),
                                               f"Certificate {(s.tls or {}).get('subject')} expires {na}.", device_id=s.device_id,
                                               details={"ip": s.ip, "port": s.port, "days_left": left},
                                               severity="critical" if left < 3 else None)
                else:
                    await alerting.resolve_alert(db, key)
            await db.commit()

    async def notifier_job(self) -> None:
        async with self.sf() as db:
            await alerting.process_outbox(db)

    async def rollup_job(self) -> None:
        async with self.sf() as db:
            await retention.rollup(db)

    async def cleanup_job(self) -> None:
        async with self.sf() as db:
            await retention.cleanup(db)
            await heartbeat.mark_disabled(db)
            await db.commit()
        async with self.sf() as db:
            res = await endpoint.cleanup(db)
            await db.commit()
            log.info("endpoint retention: %s", res)

    async def endpoint_rollup_job(self) -> None:
        """Endpoint usage rollups (1m/5m/1h/1d) for agents that sent data, and agent online/offline state."""
        async with self.sf() as db:
            await endpoint.rollup(db)
        async with self.sf() as db:
            await endpoint.mark_offline(db)
            await db.commit()

    async def endpoint_partition_job(self) -> None:
        async with self.sf() as db:
            created = await endpoint.ensure_partitions(db)
            await db.commit()
            if created:
                log.info("created endpoint partitions: %s", ", ".join(created))

    async def run(self, stop: asyncio.Event) -> None:
        async with self.sf() as db:
            await alerting.ensure_default_rules(db)
            await db.commit()

        async def sys_iv():
            return (await self.monitoring_cfg())["system_interval_s"]

        async def if_iv():
            return (await self.monitoring_cfg())["interface_interval_s"]

        async def neigh_iv():
            return (await self.monitoring_cfg())["neighbor_interval_s"]

        async def topo_iv():
            return (await self.monitoring_cfg())["topology_interval_s"]

        jobs = [
            periodic("heartbeat", lambda: 1, self.heartbeat_tick, stop),
            periodic("system_metrics", sys_iv, self.system_job, stop),
            periodic("host_interfaces", if_iv, self.interfaces_job, stop),
            periodic("snmp_poller", lambda: 15, self.snmp_job, stop, initial_delay=5),
            periodic("discovery", lambda: 2, self.discovery_job, stop),
            periodic("discovery_scheduler", lambda: 60, self.discovery_schedule_job, stop, initial_delay=10),
            periodic("notifier", lambda: 5, self.notifier_job, stop),
            periodic("rollup", lambda: 600, self.rollup_job, stop, initial_delay=30),
            periodic("retention", lambda: 6 * 3600, self.cleanup_job, stop, initial_delay=120),
            periodic("port_scanner", lambda: 2, self.portscan_job, stop, initial_delay=3),
            periodic("port_scan_scheduler", lambda: 300, self.portscan_schedule_job, stop, initial_delay=60),
            periodic("neighbors", neigh_iv, self.neighbors_job, stop, initial_delay=8),
            periodic("topology", topo_iv, self.topology_job, stop, initial_delay=45),
            periodic("dns_monitor", lambda: 10, self.dns_job, stop, initial_delay=12),
            periodic("flow_collector", lambda: 10, self.flows_job, stop, initial_delay=4),
            periodic("tls_expiry", lambda: 6 * 3600, self.tls_expiry_job, stop, initial_delay=300),
            periodic("discovery_health", lambda: 300, self.discovery_health_job, stop, initial_delay=6),
            periodic("passive_listener", lambda: 30, self.passive_job, stop, initial_delay=7),
            periodic("endpoint_rollup", lambda: 60, self.endpoint_rollup_job, stop, initial_delay=20),
            periodic("endpoint_partitions", lambda: 6 * 3600, self.endpoint_partition_job, stop, initial_delay=2),
        ]
        await asyncio.gather(*jobs)
        for t in list(self.inflight) + list(self.scan_tasks.values()) + list(self.port_tasks.values()):
            t.cancel()
        await self.flows.flush()
        await self.flows.stop()
        if self.passive:
            await asyncio.to_thread(self.passive.stop)


async def store_passive(db, batch: list[dict], iface: str | None) -> int:
    """Upsert passively observed DHCP/LLDP frames (one row per kind+MAC, newest values win)."""
    from ..services.identity import usable_mac

    merged: dict[tuple[str, str], dict] = {}
    for o in batch:
        mac = usable_mac(o.get("mac") or o.get("src_mac"))
        if not mac:
            continue
        key = (o["kind"], mac)
        cur = merged.setdefault(key, {"n": 0})
        cur.update({k: v for k, v in o.items() if v is not None})
        cur["n"] += 1
    now = datetime.now(timezone.utc)
    for (kind, mac), o in merged.items():
        hostname = o.get("hostname") if kind == "dhcp" else o.get("system_name")
        ip = o.get("ip") if kind == "dhcp" else o.get("mgmt_ip")
        details = {k: v for k, v in o.items() if k not in ("kind", "mac", "src_mac", "n", "hostname", "ip")}
        stmt = insert(PassiveObservation).values(kind=kind, mac=mac, ip=ip, hostname=hostname, interface=iface, details=details,
                                                 first_seen=now, last_seen=now, count=o["n"])
        upd = {"last_seen": now, "count": PassiveObservation.count + o["n"], "details": details, "interface": iface}
        if ip:
            upd["ip"] = ip
        if hostname:
            upd["hostname"] = hostname
        await db.execute(stmt.on_conflict_do_update(index_elements=["kind", "mac"], set_=upd))
    return len(merged)


async def main() -> None:
    os.environ.setdefault("NEXTRACE_PROCESS", "worker")
    logging.basicConfig(level=get_settings().log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    configure_psutil()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    log.info("NexTrace worker starting")
    try:
        await Worker().run(stop)
    finally:
        await dispose_engine()
        log.info("NexTrace worker stopped")


if __name__ == "__main__":
    asyncio.run(main())
