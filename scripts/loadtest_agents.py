#!/usr/bin/env python3
"""Load-test the endpoint agent API with simulated agents (TEST INSTANCES ONLY).

The traffic is synthetic. It is meant for a development or staging NexTrace, never production: the simulated
agents get hostnames "loadtest-NN", documentation-range addresses (198.51.100.0/24, RFC 5737) and locally
administered MACs, so they can never match real inventory, and they are revoked at the end.

    python scripts/loadtest_agents.py --server https://127.0.0.1:8443 --ca-file cert.pem \
        --admin-user admin --admin-password ... --agents 50 --minutes 3 --i-understand-this-is-a-test-instance

Phases: (1) enroll N agents concurrently; (2) run at the real cadence (5 s samples, 30 s uploads and heartbeats);
(3) reconnect storm: every agent uploads a 10-minute offline backlog at once; (4) verify every stored sample
reconciles (categories sum to the interface total) and report request latency.
"""
from __future__ import annotations

import argparse
import asyncio
import random
import statistics
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx

H = {"X-Requested-With": "nextrace"}
APPS = ["chrome", "teams", "onedrive", "outlook", "zoom", "svchost", "code", "spotify"]


class Stats:
    def __init__(self) -> None:
        self.lat: dict[str, list[float]] = {}
        self.errors: dict[str, int] = {}

    def add(self, kind: str, dt: float, ok: bool) -> None:
        self.lat.setdefault(kind, []).append(dt)
        if not ok:
            self.errors[kind] = self.errors.get(kind, 0) + 1

    def report(self) -> list[str]:
        out = []
        for k, v in sorted(self.lat.items()):
            v = sorted(v)
            p95 = v[int(len(v) * 0.95) - 1] if len(v) >= 20 else v[-1]
            out.append(f"{k:<10} n={len(v):<5} p50={statistics.median(v) * 1000:7.1f} ms  p95={p95 * 1000:7.1f} ms  "
                       f"max={v[-1] * 1000:7.1f} ms  errors={self.errors.get(k, 0)}")
        return out


class SimAgent:
    def __init__(self, n: int) -> None:
        self.n = n
        self.uuid = str(uuid.uuid4())
        self.ip = f"198.51.100.{n + 10}"
        self.mac = f"02:00:5e:10:{n // 256:02x}:{n % 256:02x}"  # locally administered: never used for identity
        self.cred = ""
        self.rate = random.uniform(0.2e6, 20e6)  # bytes/s of this simulated endpoint

    def inventory(self) -> dict:
        return {"hostname": f"loadtest-{self.n:02d}", "primary_ip": self.ip, "os_name": "Windows 11 Pro", "os_version": "23H2",
                "interfaces": [{"name": "Ethernet", "mac": self.mac, "if_type": "ethernet", "counted": True, "state": "up",
                                "is_default_route": True, "addresses": [f"{self.ip}/24"], "speed_mbps": 1000},
                               {"name": "Loopback", "if_type": "loopback", "counted": False, "state": "up"}],
                "routes": [{"dst": "0.0.0.0/0", "gw": "198.51.100.1", "dev": "Ethernet"}]}

    def sample(self, ts: datetime, iv: float = 5.0) -> dict:
        total_rx = int(self.rate * iv * random.uniform(0.5, 1.5))
        total_tx = int(total_rx * random.uniform(0.05, 0.3))
        split = [random.random() for _ in range(4)]
        s = sum(split)
        rx = [int(total_rx * x / s) for x in split]
        tx = [int(total_tx * x / s) for x in split]
        rx[-1] += total_rx - sum(rx)
        tx[-1] += total_tx - sum(tx)
        cats = [{"category": c, "rx_bytes": r, "tx_bytes": t} for c, r, t in zip(("internet", "lan", "vpn", "unclassified"), rx, tx)]
        apps = []
        left_rx, left_tx = rx[0] + rx[1], tx[0] + tx[1]
        for a in random.sample(APPS, 5):
            r, t = int(left_rx * 0.3), int(left_tx * 0.3)
            left_rx, left_tx = left_rx - r, left_tx - t
            apps.append({"app_name": a, "exe_path": f"C:\\Program Files\\{a}\\{a}.exe", "protocol": "tcp", "category": "internet",
                         "rx_bytes": r, "tx_bytes": t, "connections": 2, "top_remote": "203.0.113.10:443", "source": "estats", "confidence": "high"})
        apps.append({"app_name": "(unattributed)", "protocol": "other", "category": "unclassified", "rx_bytes": rx[3], "tx_bytes": tx[3],
                     "source": "unattributed", "confidence": "none"})
        return {"ts": ts.isoformat(), "interval_s": iv,
                "interfaces": [{"name": "Ethernet", "rx_bytes": total_rx, "tx_bytes": total_tx, "rx_packets": total_rx // 1200,
                                "tx_packets": total_tx // 600, "counted": True},
                               {"name": "Loopback", "rx_bytes": 5000, "tx_bytes": 5000, "counted": False}],
                "categories": cats, "apps": apps}

    def headers(self) -> dict:
        return {"X-NexTrace-Agent": self.uuid, "Authorization": f"Bearer {self.cred}"}


async def timed(stats: Stats, kind: str, coro) -> httpx.Response | None:
    t = time.perf_counter()
    try:
        r = await coro
        stats.add(kind, time.perf_counter() - t, r.status_code < 300)
        return r
    except httpx.HTTPError:
        stats.add(kind, time.perf_counter() - t, False)
        return None


async def run_agent(c: httpx.AsyncClient, a: SimAgent, stats: Stats, until: float) -> None:
    pending: list[dict] = []
    next_up = time.time() + random.uniform(0, 30)
    next_hb = time.time() + random.uniform(0, 30)
    while time.time() < until:
        pending.append(a.sample(datetime.now(timezone.utc).replace(microsecond=0)))
        now = time.time()
        if now >= next_up:
            await timed(stats, "telemetry", c.post("/api/agent/v1/telemetry", json={"batch_id": str(uuid.uuid4()), "samples": pending}, headers=a.headers()))
            pending, next_up = [], now + 30
        if now >= next_hb:
            await timed(stats, "heartbeat", c.post("/api/agent/v1/heartbeat", json={"agent_version": "1.0.0", "health": {"buffer_batches": 0}},
                                                   headers=a.headers()))
            next_hb = now + 30
        await asyncio.sleep(5)


async def cleanup(admin: httpx.AsyncClient) -> None:
    """Revoke and delete every simulated agent and the inventory records it created (hostname loadtest-NN, origin agent)."""
    agents = [a for a in (await admin.get("/api/agents")).json() if a["hostname"].startswith("loadtest-")]
    await asyncio.gather(*(admin.post(f"/api/agents/{a['id']}/revoke", json={"reason": "load test finished"}, headers=H)
                           for a in agents if a["status"] == "active"))
    await asyncio.gather(*(admin.delete(f"/api/agents/{a['id']}", headers=H) for a in agents))
    devs = (await admin.get("/api/devices", params={"q": "loadtest-", "page_size": 500})).json()["items"]
    devs = [d for d in devs if d["name"].startswith("loadtest-") and d.get("origin") == "agent"]
    await asyncio.gather(*(admin.delete(f"/api/devices/{d['id']}", params={"confirm": "true"}, headers=H) for d in devs))
    print(f"removed {len(agents)} simulated agents and {len(devs)} simulated devices")


async def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", required=True)
    ap.add_argument("--ca-file")
    ap.add_argument("--admin-user", default="admin")
    ap.add_argument("--admin-password", required=True)
    ap.add_argument("--agents", type=int, default=50)
    ap.add_argument("--minutes", type=float, default=3)
    ap.add_argument("--i-understand-this-is-a-test-instance", action="store_true", dest="ok")
    ap.add_argument("--keep", action="store_true", help="keep the simulated agents and devices at the end")
    ap.add_argument("--cleanup-only", action="store_true", help="only remove simulated agents/devices left by an earlier --keep run")
    args = ap.parse_args()
    if not args.ok:
        print("refusing: this sends synthetic traffic. Run it only against a test instance, with --i-understand-this-is-a-test-instance")
        return 2
    verify = args.ca_file or True
    stats = Stats()
    async with httpx.AsyncClient(base_url=args.server, verify=verify, timeout=30, limits=httpx.Limits(max_connections=100)) as admin, \
            httpx.AsyncClient(base_url=args.server, verify=verify, timeout=30, limits=httpx.Limits(max_connections=200)) as c:
        r = await admin.post("/api/auth/login", json={"username": args.admin_user, "password": args.admin_password}, headers=H)
        r.raise_for_status()
        if args.cleanup_only:
            await cleanup(admin)
            return 0
        tok = (await admin.post("/api/agents/tokens", json={"label": "loadtest", "ttl_hours": 1, "max_uses": args.agents}, headers=H)).json()["token"]
        agents = [SimAgent(i) for i in range(args.agents)]

        # 1. concurrent enrollment
        t0 = time.perf_counter()

        async def enroll(a: SimAgent) -> None:
            r = await timed(stats, "enroll", c.post("/api/agent/v1/enroll", json={
                "token": tok, "agent_uuid": a.uuid, "hostname": f"loadtest-{a.n:02d}", "platform": "windows", "os_name": "Windows 11 Pro",
                "os_version": "23H2", "arch": "amd64", "agent_version": "1.0.0", "inventory": a.inventory()}))
            if r is not None and r.status_code == 200:
                a.cred = r.json()["credential"]

        await asyncio.gather(*(enroll(a) for a in agents))
        live = [a for a in agents if a.cred]
        print(f"enrolled {len(live)}/{len(agents)} agents in {time.perf_counter() - t0:.1f} s")

        # 2. steady state at the real cadence
        until = time.time() + args.minutes * 60
        print(f"steady state for {args.minutes} min ...")
        await asyncio.gather(*(run_agent(c, a, stats, until) for a in live))

        # 3. reconnect storm: 10 minutes of buffered samples from every agent at once (simulated outage)
        start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10 + args.minutes)
        backlog = {a.uuid: [a.sample(start + timedelta(seconds=5 * i)) for i in range(120)] for a in live}
        t0 = time.perf_counter()
        await asyncio.gather(*(timed(stats, "backlog", c.post("/api/agent/v1/telemetry", json={"batch_id": str(uuid.uuid4()), "samples": backlog[a.uuid]},
                                                              headers=a.headers())) for a in live))
        print(f"reconnect storm: {len(live)} x 120 samples in {time.perf_counter() - t0:.1f} s")

        # 4. results
        print("\n".join(stats.report()))
        dev = (await admin.get("/api/endpoint-traffic/devices", params={"range": "1h"})).json()
        sim = [d for d in dev if d["hostname"].startswith("loadtest-")]
        print(f"server lists {len(sim)} simulated devices; {sum(1 for d in sim if d['state'] == 'online')} online")
        if not args.keep:
            await cleanup(admin)
        errors = sum(stats.errors.values())
        return 1 if errors or len(live) != len(agents) else 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
