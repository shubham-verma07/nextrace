"""Hourly rollups and data retention so the database does not grow without bound."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from .settings_store import get_section

log = logging.getLogger("nextrace.retention")

ROLLUP_SQL = [
    # heartbeat
    """
    INSERT INTO heartbeat_hourly (device_id, hour, samples, up, down, errors, avg_ms, min_ms, max_ms, avg_loss)
    SELECT device_id, date_trunc('hour', ts), count(*),
           count(*) FILTER (WHERE result='up'), count(*) FILTER (WHERE result='down'), count(*) FILTER (WHERE result='error'),
           avg(latency_ms), min(min_ms), max(max_ms), avg(loss_pct)
    FROM heartbeat_samples WHERE ts >= :since AND ts < date_trunc('hour', now())
    GROUP BY 1, 2
    ON CONFLICT (device_id, hour) DO UPDATE SET samples=EXCLUDED.samples, up=EXCLUDED.up, down=EXCLUDED.down,
      errors=EXCLUDED.errors, avg_ms=EXCLUDED.avg_ms, min_ms=EXCLUDED.min_ms, max_ms=EXCLUDED.max_ms, avg_loss=EXCLUDED.avg_loss
    """,
    # traffic
    """
    INSERT INTO traffic_hourly (interface_id, hour, samples, rx_bps_avg, tx_bps_avg, rx_bps_max, tx_bps_max,
                                rx_bytes, tx_bytes, errors, drops, util_max_pct)
    SELECT interface_id, date_trunc('hour', ts), count(*), avg(rx_bps), avg(tx_bps), max(rx_bps), max(tx_bps),
           sum(rx_bytes), sum(tx_bytes), sum(rx_errors + tx_errors), sum(rx_drops + tx_drops),
           max(greatest(util_in_pct, util_out_pct))
    FROM traffic_samples WHERE ts >= :since AND ts < date_trunc('hour', now())
    GROUP BY 1, 2
    ON CONFLICT (interface_id, hour) DO UPDATE SET samples=EXCLUDED.samples, rx_bps_avg=EXCLUDED.rx_bps_avg,
      tx_bps_avg=EXCLUDED.tx_bps_avg, rx_bps_max=EXCLUDED.rx_bps_max, tx_bps_max=EXCLUDED.tx_bps_max,
      rx_bytes=EXCLUDED.rx_bytes, tx_bytes=EXCLUDED.tx_bytes, errors=EXCLUDED.errors, drops=EXCLUDED.drops,
      util_max_pct=EXCLUDED.util_max_pct
    """,
    # system
    """
    INSERT INTO system_metrics_hourly (hour, samples, cpu_avg, cpu_max, load1_avg, mem_avg, mem_max, swap_avg, disk_avg,
                                       disk_read_bps_avg, disk_write_bps_avg, net_rx_bps_avg, net_tx_bps_avg)
    SELECT date_trunc('hour', ts), count(*), avg(cpu_pct), max(cpu_pct), avg(load1), avg(mem_pct), max(mem_pct),
           avg(swap_pct), avg(disk_pct), avg(disk_read_bps), avg(disk_write_bps), avg(net_rx_bps), avg(net_tx_bps)
    FROM system_metrics WHERE ts >= :since AND ts < date_trunc('hour', now())
    GROUP BY 1
    ON CONFLICT (hour) DO UPDATE SET samples=EXCLUDED.samples, cpu_avg=EXCLUDED.cpu_avg, cpu_max=EXCLUDED.cpu_max,
      load1_avg=EXCLUDED.load1_avg, mem_avg=EXCLUDED.mem_avg, mem_max=EXCLUDED.mem_max, swap_avg=EXCLUDED.swap_avg,
      disk_avg=EXCLUDED.disk_avg, disk_read_bps_avg=EXCLUDED.disk_read_bps_avg, disk_write_bps_avg=EXCLUDED.disk_write_bps_avg,
      net_rx_bps_avg=EXCLUDED.net_rx_bps_avg, net_tx_bps_avg=EXCLUDED.net_tx_bps_avg
    """,
]


async def rollup(db: AsyncSession, hours_back: int = 3) -> None:
    since = (datetime.now(timezone.utc) - timedelta(hours=hours_back)).replace(minute=0, second=0, microsecond=0)
    for sql in ROLLUP_SQL:
        await db.execute(text(sql), {"since": since})
    await db.commit()


async def cleanup(db: AsyncSession) -> dict:
    r = await get_section(db, "retention")
    now = datetime.now(timezone.utc)
    plan = [
        ("heartbeat_samples", "ts", r["raw_days"]),
        ("traffic_samples", "ts", r["raw_days"]),
        ("system_metrics", "ts", r["raw_days"]),
        ("heartbeat_hourly", "hour", r["hourly_days"]),
        ("traffic_hourly", "hour", r["hourly_days"]),
        ("system_metrics_hourly", "hour", r["hourly_days"]),
        ("events", "ts", r["events_days"]),
        ("diagnostic_runs", "ts", r["diagnostics_days"]),
        ("discovery_scans", "created_at", r["discovery_days"]),
        ("audit_log", "ts", r["audit_days"]),
        ("ip_history", "ts", r["hourly_days"]),
        ("notification_deliveries", "ts", r["alerts_days"]),
        ("outages", "started_at", r["hourly_days"]),
        ("snmp_metrics", "ts", r["raw_days"]),
        ("dns_checks", "ts", r["raw_days"]),
        ("flow_minutes", "ts", r["flows_days"]),
        ("port_scans", "created_at", r["port_scan_days"]),
        ("port_changes", "ts", r["port_scan_days"]),
        ("neighbor_snapshots", "ts", r["neighbor_days"]),
        ("arp_neighbors", "last_seen", r["neighbor_days"]),
    ]
    deleted = {}
    for table, col, days in plan:
        cutoff = now - timedelta(days=days)
        # delete in batches to keep transactions short
        total = 0
        while True:
            res = await db.execute(
                text(f"DELETE FROM {table} WHERE ctid IN (SELECT ctid FROM {table} WHERE {col} < :c LIMIT 20000)"),
                {"c": cutoff},
            )
            await db.commit()
            total += res.rowcount or 0
            if (res.rowcount or 0) < 20000:
                break
        deleted[table] = total
    res = await db.execute(
        text("DELETE FROM alerts WHERE status='resolved' AND resolved_at < :c"), {"c": now - timedelta(days=r["alerts_days"])}
    )
    deleted["alerts"] = res.rowcount or 0
    res = await db.execute(
        text("DELETE FROM ip_conflicts WHERE status='resolved' AND resolved_at < :c"), {"c": now - timedelta(days=r["hourly_days"])}
    )
    deleted["ip_conflicts"] = res.rowcount or 0
    await db.execute(text("DELETE FROM user_sessions WHERE expires_at < now()"))
    await db.commit()
    log.info("retention cleanup: %s", {k: v for k, v in deleted.items() if v})
    return deleted
