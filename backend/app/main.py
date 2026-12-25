"""NexTrace API application."""
from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from .api import agents, analytics, auth, endpoint_traffic, bandwidth, dashboard, devices, diagnostics, discovery, events_alerts, intel, ipam, lan, settings, system
from .config import get_settings
from .db import dispose_engine, sessionmaker
from .security import csrf_check, secret_key
from .services import alerting
from .services.proc import configure_psutil

log = logging.getLogger("nextrace")


async def watchdog(stop: asyncio.Event) -> None:
    """Raise a 'monitoring host failure' alert when worker jobs stop reporting."""
    await asyncio.sleep(90)
    while not stop.is_set():
        try:
            async with sessionmaker()() as db:
                health = await dashboard.worker_health(db)
                if health["status"] == "down" or "heartbeat" in health["stale_jobs"]:
                    a = await alerting.raise_alert(
                        db, "monitoring_host_failure", "worker:down", "Monitoring worker is not running",
                        "Monitoring jobs have stopped reporting: " + ", ".join(health["stale_jobs"] + health["failing_jobs"])
                        + ". Device states are frozen and gaps will appear in history; this is not a device outage.",
                    )
                    if a is not None and a.occurrences == 1:
                        await alerting.emit_event(db, "monitoring_failure", "Monitoring worker stopped reporting", "critical",
                                                  details={"stale_jobs": health["stale_jobs"], "failing_jobs": health["failing_jobs"]})
                elif health["status"] == "ok":
                    await alerting.resolve_alert(db, "worker:down")
                await db.commit()
        except Exception:  # noqa: BLE001
            log.exception("watchdog iteration failed")
        try:
            await asyncio.wait_for(stop.wait(), 60)
        except asyncio.TimeoutError:
            pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.basicConfig(level=get_settings().log_level, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    secret_key()
    configure_psutil()
    async with sessionmaker()() as db:
        await auth.ensure_admin(db)
        await alerting.ensure_default_rules(db)
        await db.commit()
    stop = asyncio.Event()
    task = asyncio.create_task(watchdog(stop))
    yield
    stop.set()
    task.cancel()
    await dispose_engine()


app = FastAPI(
    title="NexTrace API",
    version="2.0.0",
    description="Self-hosted network monitoring, IPAM, system monitoring and diagnostics.",
    lifespan=lifespan,
    dependencies=[Depends(csrf_check)],
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
    redoc_url=None,
)

origins = [o.strip() for o in get_settings().cors_origins.split(",") if o.strip()]
if origins:
    app.add_middleware(
        CORSMiddleware, allow_origins=origins, allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"], allow_headers=["Content-Type", "X-Requested-With"],
    )


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


@app.get("/api/health")
async def health():
    """Liveness/readiness: checks database connectivity. Unauthenticated, reveals nothing sensitive."""
    try:
        async with sessionmaker()() as db:
            await db.execute(text("SELECT 1"))
        return {"status": "ok", "time": datetime.now(timezone.utc)}
    except Exception:  # noqa: BLE001
        return JSONResponse({"status": "database unavailable"}, status_code=503)


for r in (
    auth.router, auth.users_router, dashboard.router, ipam.router, lan.router, lan.links_router, discovery.router, devices.router, devices.hb_router,
    bandwidth.router, bandwidth.snmp_router, bandwidth.netdev_router, diagnostics.router, system.router,
    events_alerts.events_router, events_alerts.alerts_router, analytics.router, analytics.reports_router, settings.router,
    intel.scans_router, intel.services_router, intel.topology_router, intel.security_router, intel.neighbors_router,
    intel.dns_router, intel.wifi_router, intel.flows_router,
    agents.agent_router, agents.router, endpoint_traffic.router,
):
    app.include_router(r)
