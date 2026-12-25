"""Read-only Docker Engine API client.

Only GET endpoints are called. In the Compose deployment NexTrace talks to a
docker-socket-proxy that exposes container listing/inspection/stats only, so even
a compromised backend cannot start, stop or exec into containers.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import httpx

from ..config import get_settings


class DockerUnavailable(Exception):
    pass


def _client() -> httpx.AsyncClient:
    s = get_settings()
    if not s.docker_enabled:
        raise DockerUnavailable("Docker integration is disabled (set NEXTRACE_DOCKER_ENABLED=true)")
    url = s.docker_url
    if url.startswith("unix://"):
        transport = httpx.AsyncHTTPTransport(uds=url[len("unix://"):])
        return httpx.AsyncClient(transport=transport, base_url="http://docker", timeout=10, trust_env=False)
    if url.startswith("tcp://"):
        url = "http://" + url[len("tcp://"):]
    return httpx.AsyncClient(base_url=url, timeout=10, trust_env=False)


async def _get(path: str, params: dict | None = None):
    try:
        async with _client() as c:
            r = await c.get(path, params=params)
    except httpx.HTTPError as e:
        raise DockerUnavailable(f"Cannot reach Docker API: {e}") from e
    if r.status_code == 403:
        raise DockerUnavailable("Docker API proxy denied the request")
    if r.status_code >= 400:
        raise DockerUnavailable(f"Docker API error HTTP {r.status_code}")
    return r.json()


async def info() -> dict:
    i = await _get("/info")
    v = await _get("/version")
    return {
        "server_version": v.get("Version"), "api_version": v.get("ApiVersion"), "os": i.get("OperatingSystem"),
        "kernel": i.get("KernelVersion"), "containers": i.get("Containers"), "running": i.get("ContainersRunning"),
        "paused": i.get("ContainersPaused"), "stopped": i.get("ContainersStopped"), "images": i.get("Images"),
        "storage_driver": i.get("Driver"), "cgroup_driver": i.get("CgroupDriver"), "cpus": i.get("NCPU"),
        "memory": i.get("MemTotal"), "name": i.get("Name"),
    }


def _cpu_pct(st: dict) -> float | None:
    try:
        cpu = st["cpu_stats"]
        pre = st["precpu_stats"]
        delta = cpu["cpu_usage"]["total_usage"] - pre["cpu_usage"]["total_usage"]
        sys_delta = cpu["system_cpu_usage"] - pre["system_cpu_usage"]
        n = cpu.get("online_cpus") or len(cpu["cpu_usage"].get("percpu_usage") or [1])
        if sys_delta > 0 and delta >= 0:
            return round(delta / sys_delta * n * 100, 2)
    except (KeyError, TypeError):
        pass
    return None


async def _stats(cid: str) -> dict:
    try:
        st = await _get(f"/containers/{cid}/stats", {"stream": "false"})
    except DockerUnavailable:
        return {}
    mem = st.get("memory_stats") or {}
    usage = mem.get("usage")
    cache = (mem.get("stats") or {}).get("inactive_file", 0)
    rx = tx = 0
    for n in (st.get("networks") or {}).values():
        rx += n.get("rx_bytes", 0)
        tx += n.get("tx_bytes", 0)
    return {
        "cpu_pct": _cpu_pct(st),
        "mem_usage": usage - cache if usage is not None else None,
        "mem_limit": mem.get("limit"),
        "net_rx": rx if st.get("networks") else None,
        "net_tx": tx if st.get("networks") else None,
    }


async def containers(with_stats: bool = True) -> list[dict]:
    rows = await _get("/containers/json", {"all": "true"})
    out = []
    for c in rows:
        out.append({
            "id": c["Id"][:12], "full_id": c["Id"], "name": (c.get("Names") or ["?"])[0].lstrip("/"),
            "image": c.get("Image"), "state": c.get("State"), "status": c.get("Status"),
            "created": datetime.fromtimestamp(c.get("Created", 0), timezone.utc).isoformat(),
            "ports": [
                {"private": p.get("PrivatePort"), "public": p.get("PublicPort"), "type": p.get("Type"), "ip": p.get("IP")}
                for p in c.get("Ports") or []
            ],
            "networks": list(((c.get("NetworkSettings") or {}).get("Networks") or {}).keys()),
        })
    if with_stats:
        running = [c for c in out if c["state"] == "running"]
        stats = await asyncio.gather(*(_stats(c["full_id"]) for c in running))
        for c, s in zip(running, stats):
            c.update(s)
    # restart counts / health / start time need inspect
    inspects = await asyncio.gather(*(_get(f"/containers/{c['full_id']}/json") for c in out), return_exceptions=True)
    for c, ins in zip(out, inspects):
        if isinstance(ins, Exception):
            continue
        st = ins.get("State") or {}
        c["restart_count"] = ins.get("RestartCount")
        c["health"] = (st.get("Health") or {}).get("Status")
        c["started_at"] = st.get("StartedAt")
        c["restart_policy"] = ((ins.get("HostConfig") or {}).get("RestartPolicy") or {}).get("Name")
    return out


async def inspect(cid: str) -> dict:
    if not cid.isalnum() or len(cid) > 64:
        raise DockerUnavailable("Invalid container id")
    ins = await _get(f"/containers/{cid}/json")
    cfg = ins.get("Config") or {}
    # Environment variables commonly hold secrets; only names are returned.
    env_names = [e.split("=", 1)[0] for e in cfg.get("Env") or []]
    return {
        "id": ins.get("Id", "")[:12], "name": ins.get("Name", "").lstrip("/"), "image": cfg.get("Image"),
        "created": ins.get("Created"), "state": ins.get("State"), "restart_count": ins.get("RestartCount"),
        "platform": ins.get("Platform"), "command": (cfg.get("Cmd") or []), "entrypoint": cfg.get("Entrypoint"),
        "env_names": env_names, "labels": cfg.get("Labels"), "exposed_ports": list((cfg.get("ExposedPorts") or {}).keys()),
        "mounts": [{"type": m.get("Type"), "source": m.get("Source"), "destination": m.get("Destination"), "rw": m.get("RW")} for m in ins.get("Mounts") or []],
        "networks": {k: {"ip": v.get("IPAddress"), "gateway": v.get("Gateway"), "mac": v.get("MacAddress")}
                     for k, v in ((ins.get("NetworkSettings") or {}).get("Networks") or {}).items()},
        "host_config": {k: (ins.get("HostConfig") or {}).get(k) for k in ("NetworkMode", "Privileged", "CapAdd", "Memory", "NanoCpus", "RestartPolicy", "PidMode")},
    }
