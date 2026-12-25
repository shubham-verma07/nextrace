"""Safe subprocess execution and host path helpers.

All external commands are executed with an argv list (never a shell), a fixed
allow-list of binaries, a timeout and an output cap.
"""
from __future__ import annotations

import asyncio
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

import psutil

from ..config import get_settings

ALLOWED_BINARIES = {"ping", "traceroute", "tracepath", "ip", "ss", "nmap", "ethtool", "avahi-resolve-address", "mtr", "iw", "nmcli"}
MAX_OUTPUT = 2 * 1024 * 1024


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def which(binary: str) -> str | None:
    return shutil.which(binary) or shutil.which(binary, path="/usr/sbin:/sbin:/usr/bin:/bin")


async def run_cmd(argv: list[str], timeout: float = 30) -> CmdResult:
    if not argv or argv[0] not in ALLOWED_BINARIES:
        raise ValueError(f"binary not allowed: {argv[:1]}")
    path = which(argv[0])
    if not path:
        return CmdResult(127, "", f"{argv[0]} is not installed")
    for a in argv[1:]:
        if not isinstance(a, str) or "\x00" in a or "\n" in a:
            raise ValueError("invalid argument")
    proc = await asyncio.create_subprocess_exec(
        path,
        *argv[1:],
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        stdin=asyncio.subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        out, err = await proc.communicate()
        return CmdResult(-1, out[:MAX_OUTPUT].decode(errors="replace"), err[:MAX_OUTPUT].decode(errors="replace"), True)
    return CmdResult(proc.returncode or 0, out[:MAX_OUTPUT].decode(errors="replace"), err[:MAX_OUTPUT].decode(errors="replace"))


async def stream_cmd(argv: list[str], timeout: float = 600):
    """Run an allow-listed binary and yield its stdout line by line (for live ping / MTR).
    The process is killed when the consumer stops iterating or the timeout expires."""
    if not argv or argv[0] not in ALLOWED_BINARIES:
        raise ValueError(f"binary not allowed: {argv[:1]}")
    path = which(argv[0])
    if not path:
        raise FileNotFoundError(f"{argv[0]} is not installed")
    for a in argv[1:]:
        if not isinstance(a, str) or "\x00" in a or "\n" in a:
            raise ValueError("invalid argument")
    proc = await asyncio.create_subprocess_exec(
        path, *argv[1:], stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT, stdin=asyncio.subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
    )
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    try:
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                line = await asyncio.wait_for(proc.stdout.readline(), remaining)
            except asyncio.TimeoutError:
                break
            if not line:
                break
            yield line.decode(errors="replace").rstrip("\n")
    finally:
        if proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
        await proc.wait()


def configure_psutil() -> None:
    s = get_settings()
    if s.host_monitoring and s.host_proc != "/proc":
        psutil.PROCFS_PATH = s.host_proc


def proc_path(*parts: str) -> Path:
    s = get_settings()
    base = s.host_proc if s.host_monitoring else "/proc"
    return Path(base, *parts)


def sys_path(*parts: str) -> Path:
    s = get_settings()
    base = s.host_sys if s.host_monitoring else "/sys"
    return Path(base, *parts)


def host_root_path(path: str) -> str:
    """Map a host mount point to where it is visible inside this process."""
    s = get_settings()
    if s.host_monitoring and s.host_root not in ("", "/"):
        return os.path.join(s.host_root, path.lstrip("/"))
    return path


def read_text(path: Path, default: str | None = None) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return default


def monitoring_scope() -> str:
    """'host' when reading the host's /proc (either natively or via mounts), else 'container'."""
    s = get_settings()
    if s.host_monitoring:
        return "host"
    return "container" if in_container() else "host"


def in_container() -> bool:
    if Path("/.dockerenv").exists():
        return True
    try:
        cg = Path("/proc/1/cgroup").read_text()
        return "docker" in cg or "kubepods" in cg or "containerd" in cg
    except OSError:
        return False
