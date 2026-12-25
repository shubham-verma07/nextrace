"""DNS server availability monitoring.

Each configured server is queried for its test record at its own interval. A failure is
a timeout, SERVFAIL or REFUSED; NXDOMAIN/NOERROR are answers and count as available.
After `failure_threshold` consecutive failures a `dns_failure` alert is raised.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import DNSCheck, DNSServer
from . import diagnostics
from .alerting import emit_event, raise_alert, resolve_alert

ANSWER_STATUSES = {"NOERROR", "NXDOMAIN", "NOANSWER"}


async def check_server(s: DNSServer) -> dict:
    res = await diagnostics.dns_lookup(s.test_name, s.record_type, s.address, s.timeout_s)
    res["ok"] = res["status"] in ANSWER_STATUSES
    return res


async def run_due(db: AsyncSession) -> int:
    now = datetime.now(timezone.utc)
    servers = (await db.execute(select(DNSServer).where(DNSServer.enabled.is_(True)))).scalars().all()
    due = [s for s in servers if s.last_check is None or (now - s.last_check).total_seconds() >= s.interval_s]
    if not due:
        return 0
    results = await asyncio.gather(*(check_server(s) for s in due))
    for s, r in zip(due, results):
        await apply(db, s, r, now)
    await db.flush()
    return len(due)


async def apply(db: AsyncSession, s: DNSServer, r: dict, now: datetime) -> None:
    db.add(DNSCheck(server_id=s.id, ts=now, query=s.test_name, rtype=s.record_type, status=r["status"], ok=r["ok"],
                    response_ms=r.get("response_ms") if r["ok"] else None, answers=len(r.get("records") or [])))
    s.last_check, s.last_status, s.last_ms = now, r["status"], r.get("response_ms") if r["ok"] else None
    label = s.name or s.address
    if r["ok"]:
        if s.consecutive_failures >= s.failure_threshold:
            await emit_event(db, "dns_recovered", f"DNS server {label} is answering again", "info", details={"server": s.address})
        await resolve_alert(db, f"dns:{s.address}", note="answering again")
        s.consecutive_failures = 0
        return
    s.consecutive_failures += 1
    if s.consecutive_failures == s.failure_threshold:
        await emit_event(db, "dns_failure", f"DNS server {label} failed {s.failure_threshold} consecutive checks ({r['status']})",
                         "critical", details={"server": s.address, "status": r["status"], "query": s.test_name})
    if s.consecutive_failures >= s.failure_threshold:
        await raise_alert(db, "dns_failure", f"dns:{s.address}", f"DNS server {label} is failing",
                          f"{s.address} did not answer {s.test_name} {s.record_type} for {s.consecutive_failures} consecutive checks "
                          f"(last status {r['status']}).", details={"server": s.address, "status": r["status"]})
