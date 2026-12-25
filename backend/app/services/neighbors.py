"""ARP / NDP neighbor intelligence.

Every poll reads the kernel neighbor table of the monitoring host and records each
(IP, MAC, interface) pair with first/last seen. From that history NexTrace derives:
  * new neighbors (a pair never seen before)
  * MAC changes (an IP now answers from a different MAC than the last one recorded)
  * suspected duplicate IPs (two MACs alternating for the same IP within 24 h)
The kernel table holds one MAC per IP, so duplicates found this way are only *suspected*;
the active ARP sweep in discovery is what confirms them.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import IPAddress, IPHistory, NeighborEntry, NeighborSnapshot
from . import netinfo, oui
from .alerting import emit_event, raise_alert
from .validation import normalize_mac

LIVE_STATES = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "COMPLETE", "NOARP"}


async def collect(db: AsyncSession) -> dict:
    now = datetime.now(timezone.utc)
    table = await netinfo.neighbors()
    first_run = (await db.execute(select(func.count()).select_from(NeighborEntry))).scalar() == 0
    counts = {"total": 0, "reachable": 0, "stale": 0, "failed": 0, "ipv4": 0, "ipv6": 0, "new_pairs": 0}
    for n in table:
        counts["total"] += 1
        counts[n["family"]] += 1
        st = (n.get("state") or "").upper()
        if "REACHABLE" in st or "PERMANENT" in st or "COMPLETE" in st:
            counts["reachable"] += 1
        elif "STALE" in st or "DELAY" in st or "PROBE" in st:
            counts["stale"] += 1
        elif "FAILED" in st or "INCOMPLETE" in st:
            counts["failed"] += 1
        mac = normalize_mac(n.get("mac"))
        ip = n.get("ip")
        if not mac or not ip or not any(s in st for s in LIVE_STATES) and st:
            continue
        iface = n.get("interface")
        e = (await db.execute(select(NeighborEntry).where(NeighborEntry.ip == ip, NeighborEntry.mac == mac,
                                                         NeighborEntry.interface == iface))).scalar_one_or_none()
        if e is not None:
            e.last_seen, e.state, e.seen_count = now, n.get("state"), (e.seen_count or 0) + 1
            continue
        # a pair we have not seen before
        prev = (await db.execute(select(NeighborEntry).where(NeighborEntry.ip == ip, NeighborEntry.mac != mac)
                                 .order_by(NeighborEntry.last_seen.desc()).limit(1))).scalar_one_or_none()
        vendor = oui.lookup(mac)
        db.add(NeighborEntry(ip=ip, mac=mac, family=n["family"], interface=iface, vendor=vendor, state=n.get("state"),
                             first_seen=now, last_seen=now, seen_count=1))
        counts["new_pairs"] += 1
        if first_run:
            continue  # the first poll only builds the baseline
        rec = (await db.execute(select(IPAddress).where(IPAddress.ip == ip))).scalar_one_or_none()
        if prev is not None:
            msg = f"{ip} moved from MAC {prev.mac} to {mac} ({vendor or 'unknown vendor'}) in the neighbor table"
            await emit_event(db, "neighbor_mac_changed", msg, "warning", device_id=rec.device_id if rec else None,
                             details={"ip": ip, "old_mac": prev.mac, "new_mac": mac, "interface": iface})
            db.add(IPHistory(ip=ip, change="mac_change", old_value=prev.mac, new_value=mac, source="neighbor table"))
            excluded = bool(rec and rec.excluded)
            if not excluded:
                await raise_alert(db, "mac_changed", f"mac_changed:{ip}:{mac}", f"MAC address changed for {ip}",
                                  msg + ". This can be a replaced NIC, a different device taking the address, or ARP spoofing.",
                                  device_id=rec.device_id if rec else None, details={"old": prev.mac, "new": mac, "source": "neighbor table"})
            if prev.last_seen > now - timedelta(hours=24):
                # the other MAC was active for the same IP within the last day: possible duplicate
                back = (await db.execute(select(IPHistory).where(
                    IPHistory.ip == ip, IPHistory.change == "mac_change", IPHistory.old_value == mac,
                    IPHistory.new_value == prev.mac, IPHistory.ts > now - timedelta(hours=24)).limit(1))).first()
                if back:
                    from .discovery import record_conflict

                    await record_conflict(db, ip, [prev.mac, mac], "suspected",
                                          {"method": "MAC alternating in the kernel neighbor table within 24 h"})
        else:
            known_mac = (await db.execute(select(NeighborEntry.id).where(NeighborEntry.mac == mac).limit(1))).first()
            if not known_mac:
                await emit_event(db, "neighbor_new", f"New neighbor {ip} ({mac}, {vendor or 'unknown vendor'}) on {iface}", "info",
                                 device_id=rec.device_id if rec else None, details={"ip": ip, "mac": mac, "interface": iface})
                if not (rec and rec.excluded):
                    await raise_alert(db, "new_neighbor", f"new_neighbor:{mac}", f"New neighbor {ip}",
                                      f"{ip} with MAC {mac} ({vendor or 'unknown vendor'}) appeared in the neighbor table on {iface}.",
                                      device_id=rec.device_id if rec else None, details={"ip": ip, "mac": mac})
    db.add(NeighborSnapshot(ts=now, **counts))
    await db.flush()
    return counts
