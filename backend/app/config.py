"""Runtime configuration, read from environment variables.

Every setting has a safe default so the API can start for local development, but
production deployments must set NEXTRACE_SECRET_KEY (see docs/DEPLOYMENT.md).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache


def _bool(name: str, default: bool) -> bool:
    v = os.getenv(name)
    if v is None:
        return default
    return v.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "NEXTRACE_DATABASE_URL",
            "postgresql+asyncpg://nextrace:nextrace@127.0.0.1:5432/nextrace",
        )
    )
    # Used for session token signing and to derive the Fernet key that encrypts
    # SNMP / notification secrets at rest.
    secret_key: str = field(default_factory=lambda: os.getenv("NEXTRACE_SECRET_KEY", ""))
    admin_username: str = field(default_factory=lambda: os.getenv("NEXTRACE_ADMIN_USER", "admin"))
    admin_password: str = field(default_factory=lambda: os.getenv("NEXTRACE_ADMIN_PASSWORD", ""))
    session_hours: int = field(default_factory=lambda: _int("NEXTRACE_SESSION_HOURS", 12))
    cookie_secure: bool = field(default_factory=lambda: _bool("NEXTRACE_COOKIE_SECURE", False))
    # Host integration. When the backend runs in a container these point at
    # read-only bind mounts of the host's /proc, /sys and root filesystem.
    host_monitoring: bool = field(default_factory=lambda: _bool("NEXTRACE_HOST_MONITORING", False))
    host_proc: str = field(default_factory=lambda: os.getenv("NEXTRACE_HOST_PROC", "/proc"))
    host_sys: str = field(default_factory=lambda: os.getenv("NEXTRACE_HOST_SYS", "/sys"))
    host_root: str = field(default_factory=lambda: os.getenv("NEXTRACE_HOST_ROOT", "/"))
    # Docker integration: URL of a (preferably read-only, filtered) Docker API.
    docker_enabled: bool = field(default_factory=lambda: _bool("NEXTRACE_DOCKER_ENABLED", False))
    docker_url: str = field(default_factory=lambda: os.getenv("NEXTRACE_DOCKER_URL", "unix:///var/run/docker.sock"))
    oui_file: str = field(default_factory=lambda: os.getenv("NEXTRACE_OUI_FILE", "/usr/share/nmap/nmap-mac-prefixes"))
    dhcp_lease_files: str = field(default_factory=lambda: os.getenv("NEXTRACE_DHCP_LEASE_FILES", ""))
    log_level: str = field(default_factory=lambda: os.getenv("NEXTRACE_LOG_LEVEL", "INFO"))
    cors_origins: str = field(default_factory=lambda: os.getenv("NEXTRACE_CORS_ORIGINS", ""))

    @property
    def sync_database_url(self) -> str:
        return self.database_url.replace("+asyncpg", "+psycopg2")


@lru_cache
def get_settings() -> Settings:
    return Settings()
