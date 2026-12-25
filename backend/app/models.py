"""SQLAlchemy ORM models for every persistent NexTrace entity.

Time-series tables (heartbeat_samples, traffic_samples, system_metrics) keep raw
samples for a configurable number of days and are rolled up into *_hourly tables
that are kept much longer (see services/retention.py).
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base

TS = DateTime(timezone=True)


def now_col(**kw):
    return mapped_column(TS, server_default=func.now(), **kw)


# --------------------------------------------------------------------------- auth
class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(128))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # admin|operator|viewer
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = now_col()
    last_login: Mapped[datetime | None] = mapped_column(TS)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(TS)


class UserSession(Base):
    __tablename__ = "user_sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = now_col()
    expires_at: Mapped[datetime] = mapped_column(TS, index=True)
    last_seen: Mapped[datetime] = now_col()
    ip: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(256))
    user: Mapped[User] = relationship(lazy="joined")


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = now_col(index=True)
    username: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str | None] = mapped_column(String(256))
    details: Mapped[dict | None] = mapped_column(JSONB)
    ip: Mapped[str | None] = mapped_column(String(64))


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = now_col(onupdate=func.now())


# --------------------------------------------------------------------------- IPAM
class Subnet(Base):
    __tablename__ = "subnets"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    cidr: Mapped[str] = mapped_column(String(64), unique=True)
    vlan: Mapped[int | None] = mapped_column(Integer)
    gateway: Mapped[str | None] = mapped_column(String(64))
    dns_servers: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    interface: Mapped[str | None] = mapped_column(String(64))
    description: Mapped[str | None] = mapped_column(Text)
    auto_detected: Mapped[bool] = mapped_column(Boolean, default=False)
    discovery_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    scan_interval_minutes: Mapped[int | None] = mapped_column(Integer)  # None = manual only
    scan_methods: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    last_scan_at: Mapped[datetime | None] = mapped_column(TS)
    created_at: Mapped[datetime] = now_col()
    # DHCP information (documentation; NexTrace does not serve DHCP)
    dhcp_start: Mapped[str | None] = mapped_column(String(64))
    dhcp_end: Mapped[str | None] = mapped_column(String(64))
    dhcp_server: Mapped[str | None] = mapped_column(String(64))
    domain: Mapped[str | None] = mapped_column(String(255))


class IPAddress(Base):
    __tablename__ = "ip_addresses"
    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), unique=True)
    subnet_id: Mapped[int | None] = mapped_column(ForeignKey("subnets.id", ondelete="SET NULL"), index=True)
    mac: Mapped[str | None] = mapped_column(String(17), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    vendor: Mapped[str | None] = mapped_column(String(128))
    device_type: Mapped[str] = mapped_column(String(32), default="unknown")
    vlan: Mapped[int | None] = mapped_column(Integer)
    # online | offline | reserved | available | unknown (computed from evidence)
    status: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    assignment: Mapped[str] = mapped_column(String(16), default="unknown")  # dhcp|static|unknown
    assignment_source: Mapped[str | None] = mapped_column(String(64))
    reserved: Mapped[bool] = mapped_column(Boolean, default=False)
    reservation_note: Mapped[str | None] = mapped_column(String(255))
    reserved_by: Mapped[str | None] = mapped_column(String(64))
    reserved_at: Mapped[datetime | None] = mapped_column(TS)
    first_seen: Mapped[datetime | None] = mapped_column(TS)
    last_seen: Mapped[datetime | None] = mapped_column(TS)
    last_response: Mapped[datetime | None] = mapped_column(TS)
    discovery_sources: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    missed_scans: Mapped[int] = mapped_column(Integer, default=0)
    response_ms: Mapped[float | None] = mapped_column(Float)
    notes: Mapped[str | None] = mapped_column(Text)
    tags: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    created_at: Mapped[datetime] = now_col()
    # security baseline: an approved address/MAC is a known, authorized device
    approved: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    approved_by: Mapped[str | None] = mapped_column(String(64))
    approved_at: Mapped[datetime | None] = mapped_column(TS)
    # excluded addresses are ignored by discovery alerts and port scans
    excluded: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    os_family: Mapped[str | None] = mapped_column(String(32))
    type_confidence: Mapped[int | None] = mapped_column(Integer)


class IPHistory(Base):
    __tablename__ = "ip_history"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    ts: Mapped[datetime] = now_col(index=True)
    change: Mapped[str] = mapped_column(String(32))  # mac_change|hostname_change|status|reserved|...
    old_value: Mapped[str | None] = mapped_column(String(255))
    new_value: Mapped[str | None] = mapped_column(String(255))
    source: Mapped[str | None] = mapped_column(String(64))
    # 0003: identity context so history survives IP/MAC moves
    mac: Mapped[str | None] = mapped_column(String(17), index=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    details: Mapped[dict | None] = mapped_column(JSONB)


class IPConflict(Base):
    __tablename__ = "ip_conflicts"
    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    macs: Mapped[list[str]] = mapped_column(ARRAY(String))
    # confirmed: >1 MAC answered ARP for the IP in one probe
    # suspected: MAC flapping observed in ARP cache / discovery over time
    confidence: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)  # active|resolved
    detected_at: Mapped[datetime] = now_col()
    last_observed: Mapped[datetime] = now_col()
    resolved_at: Mapped[datetime | None] = mapped_column(TS)
    evidence: Mapped[dict | None] = mapped_column(JSONB)


# --------------------------------------------------------------------------- discovery
class DiscoveryScan(Base):
    __tablename__ = "discovery_scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    subnet_id: Mapped[int | None] = mapped_column(ForeignKey("subnets.id", ondelete="SET NULL"))
    targets: Mapped[str] = mapped_column(String(128))
    methods: Mapped[list[str]] = mapped_column(ARRAY(String))
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)  # queued|running|completed|cancelled|failed
    progress: Mapped[float] = mapped_column(Float, default=0)
    total_hosts: Mapped[int] = mapped_column(Integer, default=0)
    scanned_hosts: Mapped[int] = mapped_column(Integer, default=0)
    found_hosts: Mapped[int] = mapped_column(Integer, default=0)
    phase: Mapped[str | None] = mapped_column(String(64))
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    triggered_by: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = now_col(index=True)
    started_at: Mapped[datetime | None] = mapped_column(TS)
    finished_at: Mapped[datetime | None] = mapped_column(TS)
    error: Mapped[str | None] = mapped_column(Text)
    warnings: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    # 0003: scheduling / reliability
    mode: Mapped[str] = mapped_column(String(16), default="full", server_default="full")  # full|incremental
    attempt: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    log: Mapped[list | None] = mapped_column(JSONB)  # [{ts, level, msg}]
    summary: Mapped[dict | None] = mapped_column(JSONB)
    interface: Mapped[str | None] = mapped_column(String(64))


class DiscoveredHost(Base):
    __tablename__ = "discovered_hosts"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("discovery_scans.id", ondelete="CASCADE"), index=True)
    ip: Mapped[str] = mapped_column(String(64))
    mac: Mapped[str | None] = mapped_column(String(17))
    extra_macs: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    hostname: Mapped[str | None] = mapped_column(String(255))
    hostname_source: Mapped[str | None] = mapped_column(String(16))
    vendor: Mapped[str | None] = mapped_column(String(128))
    device_type: Mapped[str] = mapped_column(String(32), default="unknown")
    type_reason: Mapped[str | None] = mapped_column(String(255))
    response_ms: Mapped[float | None] = mapped_column(Float)
    open_ports: Mapped[list[int] | None] = mapped_column(ARRAY(Integer))
    snmp_sysdescr: Mapped[str | None] = mapped_column(Text)
    sources: Mapped[list[str]] = mapped_column(ARRAY(String))
    status: Mapped[str] = mapped_column(String(16), default="online")
    seen_at: Mapped[datetime] = now_col()
    imported: Mapped[bool] = mapped_column(Boolean, default=False)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))
    type_confidence: Mapped[int | None] = mapped_column(Integer)
    os_family: Mapped[str | None] = mapped_column(String(32))
    ttl: Mapped[int | None] = mapped_column(Integer)
    __table_args__ = (UniqueConstraint("scan_id", "ip"),)


# --------------------------------------------------------------------------- inventory
class SNMPCredential(Base):
    __tablename__ = "snmp_credentials"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    version: Mapped[str] = mapped_column(String(4))  # 2c | 3
    community_enc: Mapped[str | None] = mapped_column(Text)
    username: Mapped[str | None] = mapped_column(String(64))
    security_level: Mapped[str | None] = mapped_column(String(16))  # noAuthNoPriv|authNoPriv|authPriv
    auth_protocol: Mapped[str | None] = mapped_column(String(16))
    auth_key_enc: Mapped[str | None] = mapped_column(Text)
    priv_protocol: Mapped[str | None] = mapped_column(String(16))
    priv_key_enc: Mapped[str | None] = mapped_column(Text)
    port: Mapped[int] = mapped_column(Integer, default=161)
    timeout_s: Mapped[float] = mapped_column(Float, default=2.0)
    retries: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = now_col()


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    # nullable since 0003: unmanaged / inventory-only devices (e.g. an unmanaged switch) have no IP
    ip: Mapped[str | None] = mapped_column(String(64), index=True)
    mac: Mapped[str | None] = mapped_column(String(17), index=True)
    vendor: Mapped[str | None] = mapped_column(String(128))
    model: Mapped[str | None] = mapped_column(String(128))
    device_type: Mapped[str] = mapped_column(String(32), default="unknown", index=True)
    subnet_id: Mapped[int | None] = mapped_column(ForeignKey("subnets.id", ondelete="SET NULL"), index=True)
    interface: Mapped[str | None] = mapped_column(String(64))
    vlan: Mapped[int | None] = mapped_column(Integer)
    connection_type: Mapped[str | None] = mapped_column(String(32))
    is_gateway: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text)
    tags: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    first_seen: Mapped[datetime] = now_col()
    last_seen: Mapped[datetime | None] = mapped_column(TS)
    created_at: Mapped[datetime] = now_col()

    # status: online|offline|warning|unknown|disabled
    status: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    status_changed_at: Mapped[datetime | None] = mapped_column(TS)

    # monitoring configuration
    monitor_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    monitor_method: Mapped[str] = mapped_column(String(8), default="icmp")  # icmp|tcp|http|https
    monitor_port: Mapped[int | None] = mapped_column(Integer)
    monitor_path: Mapped[str | None] = mapped_column(String(255))
    monitor_expect_status: Mapped[int | None] = mapped_column(Integer)
    monitor_verify_tls: Mapped[bool] = mapped_column(Boolean, default=True)
    monitor_interval_s: Mapped[int] = mapped_column(Integer, default=60)
    monitor_timeout_ms: Mapped[int] = mapped_column(Integer, default=1000)
    monitor_retries: Mapped[int] = mapped_column(Integer, default=1)
    monitor_packets: Mapped[int] = mapped_column(Integer, default=3)
    failure_threshold: Mapped[int] = mapped_column(Integer, default=3)
    recovery_threshold: Mapped[int] = mapped_column(Integer, default=2)
    latency_threshold_ms: Mapped[float | None] = mapped_column(Float, default=200)
    loss_threshold_pct: Mapped[float | None] = mapped_column(Float, default=20)
    monitoring_since: Mapped[datetime | None] = mapped_column(TS)

    # live heartbeat state
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    consecutive_successes: Mapped[int] = mapped_column(Integer, default=0)
    last_check: Mapped[datetime | None] = mapped_column(TS)
    next_check: Mapped[datetime | None] = mapped_column(TS, index=True)
    last_success: Mapped[datetime | None] = mapped_column(TS)
    last_failure: Mapped[datetime | None] = mapped_column(TS)
    last_latency_ms: Mapped[float | None] = mapped_column(Float)
    last_loss_pct: Mapped[float | None] = mapped_column(Float)
    last_error: Mapped[str | None] = mapped_column(String(255))

    # SNMP
    snmp_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    snmp_credential_id: Mapped[int | None] = mapped_column(ForeignKey("snmp_credentials.id", ondelete="SET NULL"))
    snmp_interval_s: Mapped[int] = mapped_column(Integer, default=300)
    snmp_info: Mapped[dict | None] = mapped_column(JSONB)
    snmp_last_poll: Mapped[datetime | None] = mapped_column(TS)
    snmp_last_error: Mapped[str | None] = mapped_column(String(255))
    snmp_failures: Mapped[int] = mapped_column(Integer, default=0, server_default="0")

    # fingerprint / classification (see services/fingerprint.py)
    hostname: Mapped[str | None] = mapped_column(String(255))  # DNS / mDNS / DHCP name
    os_family: Mapped[str | None] = mapped_column(String(32))
    os_name: Mapped[str | None] = mapped_column(String(128))
    os_version: Mapped[str | None] = mapped_column(String(64))  # only set from a reliable source
    os_confidence: Mapped[int | None] = mapped_column(Integer)
    os_source: Mapped[str | None] = mapped_column(String(64))
    type_confidence: Mapped[int | None] = mapped_column(Integer)
    type_source: Mapped[str | None] = mapped_column(String(128))
    type_locked: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")  # set manually
    excluded: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")

    # port scanning schedule
    port_scan_profile: Mapped[str | None] = mapped_column(String(16))
    port_scan_interval_h: Mapped[int | None] = mapped_column(Integer)
    last_port_scan_at: Mapped[datetime | None] = mapped_column(TS)

    # 0003: identity, management mode and discovery tracking
    uuid: Mapped[str] = mapped_column(UUID(as_uuid=False), server_default=text("gen_random_uuid()"), unique=True)
    # managed: has a management plane NexTrace may poll (SNMP/ICMP); unmanaged: no management interface at all
    management_mode: Mapped[str] = mapped_column(String(16), default="managed", server_default="managed")
    # inventory only: an asset record; never polled, never alerted on, status shown as "inventory_only"
    inventory_only: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    # discovery_tracked: status comes from discovery scans (online/offline with thresholds) instead of heartbeat
    discovery_tracked: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    origin: Mapped[str] = mapped_column(String(16), default="manual", server_default="manual")  # manual|discovery|import
    identity_source: Mapped[str | None] = mapped_column(String(16))  # mac|ip|manual
    mac_randomized: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    discovery_sources: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    missed_discoveries: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_discovered_at: Mapped[datetime | None] = mapped_column(TS)
    location: Mapped[str | None] = mapped_column(String(128))
    port_count: Mapped[int | None] = mapped_column(Integer)


class DeviceHistory(Base):
    __tablename__ = "device_history"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = now_col()
    field: Mapped[str] = mapped_column(String(32))  # ip|mac|status|name|monitoring|...
    old_value: Mapped[str | None] = mapped_column(String(255))
    new_value: Mapped[str | None] = mapped_column(String(255))
    actor: Mapped[str | None] = mapped_column(String(64))


# --------------------------------------------------------------------------- heartbeat
class HeartbeatSample(Base):
    __tablename__ = "heartbeat_samples"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(TS)
    # up | down | error   (error = monitoring itself failed; excluded from availability)
    result: Mapped[str] = mapped_column(String(8))
    method: Mapped[str] = mapped_column(String(8))
    latency_ms: Mapped[float | None] = mapped_column(Float)
    min_ms: Mapped[float | None] = mapped_column(Float)
    max_ms: Mapped[float | None] = mapped_column(Float)
    loss_pct: Mapped[float | None] = mapped_column(Float)
    error: Mapped[str | None] = mapped_column(String(255))
    __table_args__ = (Index("ix_hb_device_ts", "device_id", "ts"),)


class HeartbeatHourly(Base):
    __tablename__ = "heartbeat_hourly"
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)
    hour: Mapped[datetime] = mapped_column(TS, primary_key=True)
    samples: Mapped[int] = mapped_column(Integer)
    up: Mapped[int] = mapped_column(Integer)
    down: Mapped[int] = mapped_column(Integer)
    errors: Mapped[int] = mapped_column(Integer)
    avg_ms: Mapped[float | None] = mapped_column(Float)
    min_ms: Mapped[float | None] = mapped_column(Float)
    max_ms: Mapped[float | None] = mapped_column(Float)
    avg_loss: Mapped[float | None] = mapped_column(Float)


class Outage(Base):
    __tablename__ = "outages"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    started_at: Mapped[datetime] = mapped_column(TS, index=True)  # time of first failed sample
    confirmed_at: Mapped[datetime] = mapped_column(TS)  # when failure threshold was reached
    ended_at: Mapped[datetime | None] = mapped_column(TS)
    cause: Mapped[str | None] = mapped_column(String(255))


# --------------------------------------------------------------------------- interfaces / traffic
class Interface(Base):
    __tablename__ = "interfaces"
    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(8))  # host | snmp
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str | None] = mapped_column(String(255))
    alias: Mapped[str | None] = mapped_column(String(255))
    if_index: Mapped[int | None] = mapped_column(Integer)
    if_type: Mapped[str | None] = mapped_column(String(32))
    mac: Mapped[str | None] = mapped_column(String(17))
    speed_bps: Mapped[int | None] = mapped_column(BigInteger)
    speed_override_bps: Mapped[int | None] = mapped_column(BigInteger)
    mtu: Mapped[int | None] = mapped_column(Integer)
    oper_status: Mapped[str | None] = mapped_column(String(16))
    admin_status: Mapped[str | None] = mapped_column(String(16))
    monitored: Mapped[bool] = mapped_column(Boolean, default=True)
    util_threshold_pct: Mapped[float | None] = mapped_column(Float, default=85)
    last_polled: Mapped[datetime | None] = mapped_column(TS)
    last_status_change: Mapped[datetime | None] = mapped_column(TS)
    # last raw counters for delta computation
    last_counters: Mapped[dict | None] = mapped_column(JSONB)
    # latest computed rates
    rx_bps: Mapped[float | None] = mapped_column(Float)
    tx_bps: Mapped[float | None] = mapped_column(Float)
    created_at: Mapped[datetime] = now_col()
    __table_args__ = (UniqueConstraint("source", "device_id", "name", name="uq_iface_source_dev_name"),)


class TrafficSample(Base):
    __tablename__ = "traffic_samples"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    interface_id: Mapped[int] = mapped_column(ForeignKey("interfaces.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(TS)
    interval_s: Mapped[float] = mapped_column(Float)
    rx_bps: Mapped[float] = mapped_column(Float)
    tx_bps: Mapped[float] = mapped_column(Float)
    rx_bytes: Mapped[int] = mapped_column(BigInteger)
    tx_bytes: Mapped[int] = mapped_column(BigInteger)
    rx_errors: Mapped[int] = mapped_column(BigInteger, default=0)
    tx_errors: Mapped[int] = mapped_column(BigInteger, default=0)
    rx_drops: Mapped[int] = mapped_column(BigInteger, default=0)
    tx_drops: Mapped[int] = mapped_column(BigInteger, default=0)
    util_in_pct: Mapped[float | None] = mapped_column(Float)
    util_out_pct: Mapped[float | None] = mapped_column(Float)
    oper_status: Mapped[str | None] = mapped_column(String(16))
    __table_args__ = (Index("ix_traffic_iface_ts", "interface_id", "ts"),)


class TrafficHourly(Base):
    __tablename__ = "traffic_hourly"
    interface_id: Mapped[int] = mapped_column(ForeignKey("interfaces.id", ondelete="CASCADE"), primary_key=True)
    hour: Mapped[datetime] = mapped_column(TS, primary_key=True)
    samples: Mapped[int] = mapped_column(Integer)
    rx_bps_avg: Mapped[float] = mapped_column(Float)
    tx_bps_avg: Mapped[float] = mapped_column(Float)
    rx_bps_max: Mapped[float] = mapped_column(Float)
    tx_bps_max: Mapped[float] = mapped_column(Float)
    rx_bytes: Mapped[int] = mapped_column(BigInteger)
    tx_bytes: Mapped[int] = mapped_column(BigInteger)
    errors: Mapped[int] = mapped_column(BigInteger)
    drops: Mapped[int] = mapped_column(BigInteger)
    util_max_pct: Mapped[float | None] = mapped_column(Float)


class SNMPMacEntry(Base):
    __tablename__ = "snmp_mac_table"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    mac: Mapped[str] = mapped_column(String(17))
    vlan: Mapped[int | None] = mapped_column(Integer)
    bridge_port: Mapped[int | None] = mapped_column(Integer)
    if_index: Mapped[int | None] = mapped_column(Integer)
    if_name: Mapped[str | None] = mapped_column(String(128))
    entry_status: Mapped[str | None] = mapped_column(String(16))
    seen_at: Mapped[datetime] = now_col()


class SNMPNeighbor(Base):
    __tablename__ = "snmp_neighbors"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    protocol: Mapped[str] = mapped_column(String(8))  # lldp|cdp
    local_port: Mapped[str | None] = mapped_column(String(128))
    remote_name: Mapped[str | None] = mapped_column(String(255))
    remote_port: Mapped[str | None] = mapped_column(String(255))
    remote_address: Mapped[str | None] = mapped_column(String(64))
    remote_platform: Mapped[str | None] = mapped_column(String(255))
    remote_chassis: Mapped[str | None] = mapped_column(String(128))
    seen_at: Mapped[datetime] = now_col()


# --------------------------------------------------------------------------- system metrics
class SystemMetric(Base):
    __tablename__ = "system_metrics"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = mapped_column(TS, index=True)
    scope: Mapped[str] = mapped_column(String(16), default="host")  # host | container
    cpu_pct: Mapped[float] = mapped_column(Float)
    load1: Mapped[float | None] = mapped_column(Float)
    load5: Mapped[float | None] = mapped_column(Float)
    load15: Mapped[float | None] = mapped_column(Float)
    mem_total: Mapped[int] = mapped_column(BigInteger)
    mem_used: Mapped[int] = mapped_column(BigInteger)
    mem_pct: Mapped[float] = mapped_column(Float)
    swap_total: Mapped[int] = mapped_column(BigInteger)
    swap_used: Mapped[int] = mapped_column(BigInteger)
    swap_pct: Mapped[float] = mapped_column(Float)
    disk_pct: Mapped[float | None] = mapped_column(Float)  # max utilization across monitored mounts
    disk_read_bps: Mapped[float | None] = mapped_column(Float)
    disk_write_bps: Mapped[float | None] = mapped_column(Float)
    disk_read_iops: Mapped[float | None] = mapped_column(Float)
    disk_write_iops: Mapped[float | None] = mapped_column(Float)
    net_rx_bps: Mapped[float | None] = mapped_column(Float)
    net_tx_bps: Mapped[float | None] = mapped_column(Float)
    disks: Mapped[dict | None] = mapped_column(JSONB)  # {mount: pct}


class SystemMetricHourly(Base):
    __tablename__ = "system_metrics_hourly"
    hour: Mapped[datetime] = mapped_column(TS, primary_key=True)
    samples: Mapped[int] = mapped_column(Integer)
    cpu_avg: Mapped[float] = mapped_column(Float)
    cpu_max: Mapped[float] = mapped_column(Float)
    load1_avg: Mapped[float | None] = mapped_column(Float)
    mem_avg: Mapped[float] = mapped_column(Float)
    mem_max: Mapped[float] = mapped_column(Float)
    swap_avg: Mapped[float] = mapped_column(Float)
    disk_avg: Mapped[float | None] = mapped_column(Float)
    disk_read_bps_avg: Mapped[float | None] = mapped_column(Float)
    disk_write_bps_avg: Mapped[float | None] = mapped_column(Float)
    net_rx_bps_avg: Mapped[float | None] = mapped_column(Float)
    net_tx_bps_avg: Mapped[float | None] = mapped_column(Float)


# --------------------------------------------------------------------------- events & alerts
class Event(Base):
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = now_col(index=True)
    type: Mapped[str] = mapped_column(String(48), index=True)
    severity: Mapped[str] = mapped_column(String(12), default="info", index=True)  # info|warning|critical
    message: Mapped[str] = mapped_column(Text)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    subnet_id: Mapped[int | None] = mapped_column(ForeignKey("subnets.id", ondelete="SET NULL"))
    interface_id: Mapped[int | None] = mapped_column(ForeignKey("interfaces.id", ondelete="SET NULL"))
    details: Mapped[dict | None] = mapped_column(JSONB)


class AlertRule(Base):
    __tablename__ = "alert_rules"
    id: Mapped[int] = mapped_column(primary_key=True)
    type: Mapped[str] = mapped_column(String(48), unique=True)
    name: Mapped[str] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    severity: Mapped[str] = mapped_column(String(12), default="warning")
    threshold: Mapped[float | None] = mapped_column(Float)
    cooldown_s: Mapped[int] = mapped_column(Integer, default=900)
    notify: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_on_resolve: Mapped[bool] = mapped_column(Boolean, default=True)
    channel_ids: Mapped[list[int] | None] = mapped_column(ARRAY(Integer))  # None = all enabled channels


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    type: Mapped[str] = mapped_column(String(48), index=True)
    dedup_key: Mapped[str] = mapped_column(String(255), index=True)
    severity: Mapped[str] = mapped_column(String(12))
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)  # active|acknowledged|resolved
    title: Mapped[str] = mapped_column(String(255))
    message: Mapped[str] = mapped_column(Text)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    interface_id: Mapped[int | None] = mapped_column(ForeignKey("interfaces.id", ondelete="SET NULL"))
    first_triggered: Mapped[datetime] = now_col()
    last_triggered: Mapped[datetime] = now_col()
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    last_notified_at: Mapped[datetime | None] = mapped_column(TS)
    acknowledged_by: Mapped[str | None] = mapped_column(String(64))
    acknowledged_at: Mapped[datetime | None] = mapped_column(TS)
    resolved_at: Mapped[datetime | None] = mapped_column(TS)
    resolved_by: Mapped[str | None] = mapped_column(String(64))  # username or "auto"
    details: Mapped[dict | None] = mapped_column(JSONB)
    __table_args__ = (
        Index("uq_alert_open_dedup", "dedup_key", unique=True, postgresql_where="status <> 'resolved'"),
    )


class NotificationChannel(Base):
    __tablename__ = "notification_channels"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    type: Mapped[str] = mapped_column(String(16))  # email|telegram|webhook
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    min_severity: Mapped[str] = mapped_column(String(12), default="warning")
    config_enc: Mapped[str] = mapped_column(Text)  # Fernet-encrypted JSON
    created_at: Mapped[datetime] = now_col()


class NotificationDelivery(Base):
    __tablename__ = "notification_deliveries"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = now_col(index=True)
    alert_id: Mapped[int | None] = mapped_column(ForeignKey("alerts.id", ondelete="SET NULL"), index=True)
    channel_id: Mapped[int | None] = mapped_column(ForeignKey("notification_channels.id", ondelete="SET NULL"))
    channel_name: Mapped[str | None] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))  # trigger|resolve|test
    status: Mapped[str] = mapped_column(String(16), index=True)  # pending|sent|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime | None] = mapped_column(TS)
    sent_at: Mapped[datetime | None] = mapped_column(TS)
    error: Mapped[str | None] = mapped_column(Text)


# --------------------------------------------------------------------------- operations
class DiagnosticRun(Base):
    __tablename__ = "diagnostic_runs"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = now_col(index=True)
    username: Mapped[str | None] = mapped_column(String(64))
    tool: Mapped[str] = mapped_column(String(24))
    target: Mapped[str | None] = mapped_column(String(255))
    params: Mapped[dict | None] = mapped_column(JSONB)
    status: Mapped[str] = mapped_column(String(16))
    duration_ms: Mapped[float | None] = mapped_column(Float)
    summary: Mapped[dict | None] = mapped_column(JSONB)


class WorkerStatus(Base):
    __tablename__ = "worker_status"
    job: Mapped[str] = mapped_column(String(48), primary_key=True)
    last_run: Mapped[datetime | None] = mapped_column(TS)
    last_success: Mapped[datetime | None] = mapped_column(TS)
    last_error: Mapped[str | None] = mapped_column(Text)
    last_error_at: Mapped[datetime | None] = mapped_column(TS)
    last_duration_ms: Mapped[float | None] = mapped_column(Float)
    runs: Mapped[int] = mapped_column(BigInteger, default=0)
    failures: Mapped[int] = mapped_column(BigInteger, default=0)


# --------------------------------------------------------------------------- network intelligence (0002)
class DeviceFingerprint(Base):
    """Latest fingerprint per IP: classification and OS with confidence and the evidence behind it."""
    __tablename__ = "fingerprints"
    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), unique=True)
    mac: Mapped[str | None] = mapped_column(String(17))
    device_type: Mapped[str] = mapped_column(String(32), default="unknown")
    type_confidence: Mapped[int] = mapped_column(Integer, default=0)
    type_source: Mapped[str | None] = mapped_column(String(128))
    os_family: Mapped[str | None] = mapped_column(String(32))
    os_name: Mapped[str | None] = mapped_column(String(128))
    os_version: Mapped[str | None] = mapped_column(String(64))
    os_confidence: Mapped[int] = mapped_column(Integer, default=0)
    os_source: Mapped[str | None] = mapped_column(String(64))
    ttl: Mapped[int | None] = mapped_column(Integer)
    evidence: Mapped[list | None] = mapped_column(JSONB)  # [{signal, value, suggests, weight, source}]
    candidates: Mapped[dict | None] = mapped_column(JSONB)  # {type: score} incl. below-threshold guesses
    updated_at: Mapped[datetime] = now_col(onupdate=func.now())


class PortScan(Base):
    __tablename__ = "port_scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    target: Mapped[str] = mapped_column(String(64), index=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    profile: Mapped[str] = mapped_column(String(16))  # common|extended|custom|full
    ports_spec: Mapped[str] = mapped_column(Text)
    service_detection: Mapped[bool] = mapped_column(Boolean, default=True)
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)  # queued|running|completed|cancelled|failed
    progress: Mapped[float] = mapped_column(Float, default=0)
    phase: Mapped[str | None] = mapped_column(String(64))
    total_ports: Mapped[int] = mapped_column(Integer, default=0)
    scanned_ports: Mapped[int] = mapped_column(Integer, default=0)
    open_ports: Mapped[int] = mapped_column(Integer, default=0)
    closed_ports: Mapped[int] = mapped_column(Integer, default=0)
    filtered_ports: Mapped[int] = mapped_column(Integer, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    triggered_by: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = now_col(index=True)
    started_at: Mapped[datetime | None] = mapped_column(TS)
    finished_at: Mapped[datetime | None] = mapped_column(TS)
    error: Mapped[str | None] = mapped_column(Text)
    warnings: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    summary: Mapped[dict | None] = mapped_column(JSONB)


class PortResult(Base):
    """Per-scan results: every open port, plus closed/filtered ports that were open before (for change tracking)."""
    __tablename__ = "port_results"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("port_scans.id", ondelete="CASCADE"), index=True)
    ip: Mapped[str] = mapped_column(String(64))
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(4), default="tcp")
    state: Mapped[str] = mapped_column(String(16))  # open|closed|filtered
    service: Mapped[str | None] = mapped_column(String(64))
    product: Mapped[str | None] = mapped_column(String(128))
    version: Mapped[str | None] = mapped_column(String(64))
    method: Mapped[str | None] = mapped_column(String(32))  # banner|http|tls|nmap|port-table
    response_ms: Mapped[float | None] = mapped_column(Float)
    extra: Mapped[dict | None] = mapped_column(JSONB)
    ts: Mapped[datetime] = now_col()


class ServiceRecord(Base):
    """Current known state of each (ip, protocol, port); `baseline` marks expected services."""
    __tablename__ = "services"
    id: Mapped[int] = mapped_column(primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    protocol: Mapped[str] = mapped_column(String(4), default="tcp")
    port: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(16))
    service: Mapped[str | None] = mapped_column(String(64))
    product: Mapped[str | None] = mapped_column(String(128))
    version: Mapped[str | None] = mapped_column(String(64))
    banner: Mapped[str | None] = mapped_column(String(512))
    tls: Mapped[dict | None] = mapped_column(JSONB)
    baseline: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = now_col()
    last_seen: Mapped[datetime] = now_col()
    last_change: Mapped[datetime | None] = mapped_column(TS)
    last_scan_id: Mapped[int | None] = mapped_column(ForeignKey("port_scans.id", ondelete="SET NULL"))
    __table_args__ = (UniqueConstraint("ip", "protocol", "port", name="uq_service_ip_proto_port"),)


class PortChange(Base):
    __tablename__ = "port_changes"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = now_col(index=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    protocol: Mapped[str] = mapped_column(String(4), default="tcp")
    port: Mapped[int] = mapped_column(Integer)
    change: Mapped[str] = mapped_column(String(24))  # opened|reopened|closed|filtered|service_changed
    old_state: Mapped[str | None] = mapped_column(String(16))
    new_state: Mapped[str | None] = mapped_column(String(16))
    old_service: Mapped[str | None] = mapped_column(String(160))
    new_service: Mapped[str | None] = mapped_column(String(160))
    in_baseline: Mapped[bool | None] = mapped_column(Boolean)
    scan_id: Mapped[int | None] = mapped_column(ForeignKey("port_scans.id", ondelete="SET NULL"))


class NeighborEntry(Base):
    """Every (IP, MAC, interface) pair observed in the kernel neighbor (ARP/NDP) table, with first/last seen."""
    __tablename__ = "arp_neighbors"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    mac: Mapped[str] = mapped_column(String(17), index=True)
    family: Mapped[str] = mapped_column(String(5))
    interface: Mapped[str | None] = mapped_column(String(64))
    vendor: Mapped[str | None] = mapped_column(String(128))
    state: Mapped[str | None] = mapped_column(String(16))
    first_seen: Mapped[datetime] = now_col()
    last_seen: Mapped[datetime] = now_col(index=True)
    seen_count: Mapped[int] = mapped_column(Integer, default=1)
    __table_args__ = (UniqueConstraint("ip", "mac", "interface", name="uq_neighbor_ip_mac_if"),)


class NeighborSnapshot(Base):
    __tablename__ = "neighbor_snapshots"
    ts: Mapped[datetime] = mapped_column(TS, primary_key=True)
    total: Mapped[int] = mapped_column(Integer)
    reachable: Mapped[int] = mapped_column(Integer)
    stale: Mapped[int] = mapped_column(Integer)
    failed: Mapped[int] = mapped_column(Integer)
    ipv4: Mapped[int] = mapped_column(Integer)
    ipv6: Mapped[int] = mapped_column(Integer)
    new_pairs: Mapped[int] = mapped_column(Integer, default=0)


class DNSServer(Base):
    __tablename__ = "dns_servers"
    id: Mapped[int] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(String(64), unique=True)
    name: Mapped[str | None] = mapped_column(String(128))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    test_name: Mapped[str] = mapped_column(String(253), default="example.com")
    record_type: Mapped[str] = mapped_column(String(8), default="A")
    interval_s: Mapped[int] = mapped_column(Integer, default=60)
    timeout_s: Mapped[float] = mapped_column(Float, default=3.0)
    failure_threshold: Mapped[int] = mapped_column(Integer, default=3)
    last_check: Mapped[datetime | None] = mapped_column(TS)
    last_status: Mapped[str | None] = mapped_column(String(16))
    last_ms: Mapped[float | None] = mapped_column(Float)
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = now_col()


class DNSCheck(Base):
    __tablename__ = "dns_checks"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("dns_servers.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(TS)
    query: Mapped[str] = mapped_column(String(253))
    rtype: Mapped[str] = mapped_column(String(8))
    status: Mapped[str] = mapped_column(String(16))  # NOERROR|NXDOMAIN|SERVFAIL|TIMEOUT|...
    ok: Mapped[bool] = mapped_column(Boolean)
    response_ms: Mapped[float | None] = mapped_column(Float)
    answers: Mapped[int] = mapped_column(Integer, default=0)
    __table_args__ = (Index("ix_dns_checks_server_ts", "server_id", "ts"),)


class SNMPMetric(Base):
    __tablename__ = "snmp_metrics"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(TS)
    cpu_pct: Mapped[float | None] = mapped_column(Float)
    mem_total: Mapped[int | None] = mapped_column(BigInteger)
    mem_used: Mapped[int | None] = mapped_column(BigInteger)
    mem_pct: Mapped[float | None] = mapped_column(Float)
    source: Mapped[str | None] = mapped_column(String(32))  # host-resources|ucd|cisco
    __table_args__ = (Index("ix_snmp_metrics_dev_ts", "device_id", "ts"),)


class SNMPVlan(Base):
    __tablename__ = "snmp_vlans"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    vlan_id: Mapped[int] = mapped_column(Integer)
    name: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str | None] = mapped_column(String(16))
    untagged_ports: Mapped[list[str] | None] = mapped_column(ARRAY(String))
    source: Mapped[str | None] = mapped_column(String(16))  # qbridge|cisco-vtp
    seen_at: Mapped[datetime] = now_col()


class TopologyLink(Base):
    """Evidence-based links. confidence='confirmed' only for LLDP/CDP/switch forwarding-table evidence."""
    __tablename__ = "topology_links"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    a_node: Mapped[str] = mapped_column(String(96), index=True)
    a_port: Mapped[str | None] = mapped_column(String(128))
    b_node: Mapped[str] = mapped_column(String(96), index=True)
    b_port: Mapped[str | None] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(16))  # lldp|cdp|fdb|fdb_shared|route|subnet
    confidence: Mapped[str] = mapped_column(String(12))  # confirmed|inferred
    evidence: Mapped[dict | None] = mapped_column(JSONB)
    first_seen: Mapped[datetime] = now_col()
    last_seen: Mapped[datetime] = now_col()
    __table_args__ = (UniqueConstraint("a_node", "b_node", "kind", name="uq_topology_link"),)


class FlowExporter(Base):
    __tablename__ = "flow_exporters"
    id: Mapped[int] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(String(64), unique=True)
    protocol: Mapped[str] = mapped_column(String(16))  # netflow5|netflow9|ipfix|sflow5
    sampling_rate: Mapped[int | None] = mapped_column(Integer)
    first_seen: Mapped[datetime] = now_col()
    last_seen: Mapped[datetime] = now_col()
    packets: Mapped[int] = mapped_column(BigInteger, default=0)
    flows: Mapped[int] = mapped_column(BigInteger, default=0)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"))


class FlowMinute(Base):
    """Flow records aggregated per minute by (exporter, src, dst, protocol, service port)."""
    __tablename__ = "flow_minutes"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    ts: Mapped[datetime] = mapped_column(TS, index=True)
    exporter_id: Mapped[int] = mapped_column(ForeignKey("flow_exporters.id", ondelete="CASCADE"))
    src_ip: Mapped[str] = mapped_column(String(64), index=True)
    dst_ip: Mapped[str] = mapped_column(String(64), index=True)
    protocol: Mapped[int] = mapped_column(Integer)
    port: Mapped[int] = mapped_column(Integer)
    bytes: Mapped[int] = mapped_column(BigInteger)
    packets: Mapped[int] = mapped_column(BigInteger)
    flows: Mapped[int] = mapped_column(Integer)
    __table_args__ = (UniqueConstraint("ts", "exporter_id", "src_ip", "dst_ip", "protocol", "port", name="uq_flow_minute"),)


# --------------------------------------------------------------------------- LAN discovery (0003)
class DeviceLink(Base):
    """User-maintained topology relationships (e.g. endpoints attached to an unmanaged switch).

    ``verified`` is False by default: the user associated the devices but nothing proved the physical path,
    so the link is drawn dashed (inferred). It becomes solid only when a user explicitly marks it as
    physically verified. Ports are only stored when a user typed them; NexTrace never guesses a port.
    """
    __tablename__ = "device_links"
    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)  # e.g. the switch
    child_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)  # e.g. the endpoint
    parent_port: Mapped[str | None] = mapped_column(String(64))
    child_port: Mapped[str | None] = mapped_column(String(64))
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    note: Mapped[str | None] = mapped_column(String(255))
    created_by: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = now_col()
    __table_args__ = (UniqueConstraint("parent_id", "child_id", name="uq_device_link"),)


class PassiveObservation(Base):
    """Frames heard passively on the LAN interface: DHCP client broadcasts and LLDP announcements."""
    __tablename__ = "passive_observations"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(String(8))  # dhcp|lldp
    mac: Mapped[str] = mapped_column(String(17), index=True)
    ip: Mapped[str | None] = mapped_column(String(64))
    hostname: Mapped[str | None] = mapped_column(String(255))
    interface: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict | None] = mapped_column(JSONB)
    first_seen: Mapped[datetime] = now_col()
    last_seen: Mapped[datetime] = now_col()
    count: Mapped[int] = mapped_column(Integer, default=1)
    __table_args__ = (UniqueConstraint("kind", "mac", name="uq_passive_kind_mac"),)


# --------------------------------------------------------------------------- endpoint agents (0004)
# Telemetry reported by the NexTrace endpoint agent (Go, Windows/Linux). Raw tables
# (endpoint_traffic_samples, endpoint_category_samples, endpoint_app_traffic) are range-partitioned by
# day in the migration and dropped partition-by-partition by retention; tests create them unpartitioned.
class EndpointEnrollmentToken(Base):
    """One-time (or limited-use) enrollment token. Only a hash is stored; the token is shown once."""
    __tablename__ = "endpoint_enrollment_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    prefix: Mapped[str] = mapped_column(String(16))  # first characters, to recognise a token in the list
    label: Mapped[str | None] = mapped_column(String(128))
    created_by: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = now_col()
    expires_at: Mapped[datetime] = mapped_column(TS)
    max_uses: Mapped[int] = mapped_column(Integer, default=1)
    uses: Mapped[int] = mapped_column(Integer, default=0)
    last_used_at: Mapped[datetime | None] = mapped_column(TS)
    revoked_at: Mapped[datetime | None] = mapped_column(TS)


class EndpointAgent(Base):
    __tablename__ = "endpoint_agents"
    id: Mapped[int] = mapped_column(primary_key=True)
    uuid: Mapped[str] = mapped_column(String(36), unique=True)  # generated by the agent, stable across IP changes
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), index=True)
    hostname: Mapped[str] = mapped_column(String(255))
    platform: Mapped[str] = mapped_column(String(16))  # windows|linux
    os_name: Mapped[str | None] = mapped_column(String(128))
    os_version: Mapped[str | None] = mapped_column(String(128))
    arch: Mapped[str | None] = mapped_column(String(16))
    agent_version: Mapped[str | None] = mapped_column(String(32))
    machine_id: Mapped[str | None] = mapped_column(String(64))  # SHA-256 of the OS machine id, never the raw id
    primary_mac: Mapped[str | None] = mapped_column(String(17), index=True)
    primary_ip: Mapped[str | None] = mapped_column(String(64))
    last_source_ip: Mapped[str | None] = mapped_column(String(64))
    credential_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    prev_credential_hash: Mapped[str | None] = mapped_column(String(64))
    prev_credential_until: Mapped[datetime | None] = mapped_column(TS)
    credential_issued_at: Mapped[datetime | None] = mapped_column(TS)
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)  # active|revoked
    enrolled_at: Mapped[datetime] = now_col()
    enrollment_token_id: Mapped[int | None] = mapped_column(ForeignKey("endpoint_enrollment_tokens.id", ondelete="SET NULL"))
    last_heartbeat: Mapped[datetime | None] = mapped_column(TS)
    last_metrics_at: Mapped[datetime | None] = mapped_column(TS)
    last_inventory_at: Mapped[datetime | None] = mapped_column(TS)
    capabilities: Mapped[dict | None] = mapped_column(JSONB)
    health: Mapped[dict | None] = mapped_column(JSONB)
    inventory: Mapped[dict | None] = mapped_column(JSONB)  # routes, VPN detection, boundary notes
    config_version: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    config_override: Mapped[dict | None] = mapped_column(JSONB)
    update_status: Mapped[dict | None] = mapped_column(JSONB)
    current_rx_bps: Mapped[float | None] = mapped_column(Float)
    current_tx_bps: Mapped[float | None] = mapped_column(Float)
    revoked_at: Mapped[datetime | None] = mapped_column(TS)
    revoked_by: Mapped[str | None] = mapped_column(String(64))
    revoke_reason: Mapped[str | None] = mapped_column(String(255))


class EndpointInterface(Base):
    __tablename__ = "endpoint_interfaces"
    id: Mapped[int] = mapped_column(primary_key=True)
    agent_id: Mapped[int] = mapped_column(ForeignKey("endpoint_agents.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str | None] = mapped_column(String(255))
    mac: Mapped[str | None] = mapped_column(String(17))
    if_type: Mapped[str] = mapped_column(String(16), default="other")  # ethernet|wifi|vpn|virtual|loopback|cellular|other
    counted: Mapped[bool] = mapped_column(Boolean, default=False)  # inside the measurement boundary (physical uplinks)
    state: Mapped[str | None] = mapped_column(String(16))
    speed_mbps: Mapped[int | None] = mapped_column(Integer)
    mtu: Mapped[int | None] = mapped_column(Integer)
    addresses: Mapped[list | None] = mapped_column(JSONB)
    is_default_route: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = now_col()
    updated_at: Mapped[datetime] = now_col()
    __table_args__ = (UniqueConstraint("agent_id", "name", name="uq_endpoint_interface"),)


class EndpointTrafficSample(Base):
    """Per-interface byte/packet deltas over one collection interval (computed on the agent from OS counters)."""
    __tablename__ = "endpoint_traffic_samples"
    ts: Mapped[datetime] = mapped_column(TS, primary_key=True)
    agent_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    interface: Mapped[str] = mapped_column(String(128), primary_key=True)
    interval_s: Mapped[float] = mapped_column(Float)
    rx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    tx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    rx_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    tx_packets: Mapped[int] = mapped_column(BigInteger, default=0)
    counted: Mapped[bool] = mapped_column(Boolean, default=True)
    reset: Mapped[bool] = mapped_column(Boolean, default=False)  # counter reset/wrap detected in this interval
    __table_args__ = (Index("ix_endpoint_traffic_agent_ts", "agent_id", "ts"),)


class EndpointCategorySample(Base):
    """Route-aware traffic categories for one interval: internet|lan|vpn|localhost|multicast|unclassified."""
    __tablename__ = "endpoint_category_samples"
    ts: Mapped[datetime] = mapped_column(TS, primary_key=True)
    agent_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    category: Mapped[str] = mapped_column(String(16), primary_key=True)
    interval_s: Mapped[float] = mapped_column(Float)
    rx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    tx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    __table_args__ = (Index("ix_endpoint_category_agent_ts", "agent_id", "ts"),)


class EndpointAppTraffic(Base):
    """Per-process network bytes for one interval. ``app_key`` identifies (process, pid, start time, protocol, category)."""
    __tablename__ = "endpoint_app_traffic"
    ts: Mapped[datetime] = mapped_column(TS, primary_key=True)
    agent_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    interval_s: Mapped[float] = mapped_column(Float)
    app_name: Mapped[str] = mapped_column(String(255))
    exe_path: Mapped[str | None] = mapped_column(String(1024))
    pid: Mapped[int | None] = mapped_column(Integer)
    proc_start: Mapped[int | None] = mapped_column(BigInteger)  # unix ms; with pid it survives PID reuse
    protocol: Mapped[str] = mapped_column(String(8))  # tcp|udp|other
    category: Mapped[str] = mapped_column(String(16))
    rx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    tx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    connections: Mapped[int] = mapped_column(Integer, default=0)
    top_remote: Mapped[str | None] = mapped_column(String(80))
    source: Mapped[str] = mapped_column(String(16))  # ebpf|sock_diag|estats|unattributed
    confidence: Mapped[str] = mapped_column(String(8))  # high|medium|low|none
    __table_args__ = (Index("ix_endpoint_app_agent_ts", "agent_id", "ts"),)


class EndpointUsageRollup(Base):
    """Usage aggregates per granularity (1m, 5m, 1h, 1d) and scope (total or a traffic category)."""
    __tablename__ = "endpoint_usage_rollups"
    granularity: Mapped[str] = mapped_column(String(4), primary_key=True)
    agent_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scope: Mapped[str] = mapped_column(String(16), primary_key=True)
    bucket: Mapped[datetime] = mapped_column(TS, primary_key=True)
    rx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    tx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    peak_rx_bps: Mapped[float | None] = mapped_column(Float)
    peak_tx_bps: Mapped[float | None] = mapped_column(Float)
    samples: Mapped[int] = mapped_column(Integer, default=0)
    __table_args__ = (Index("ix_endpoint_usage_gran_bucket", "granularity", "bucket"),)


class EndpointAppRollup(Base):
    __tablename__ = "endpoint_app_rollups"
    granularity: Mapped[str] = mapped_column(String(4), primary_key=True)
    agent_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_name: Mapped[str] = mapped_column(String(255), primary_key=True)
    category: Mapped[str] = mapped_column(String(16), primary_key=True)
    protocol: Mapped[str] = mapped_column(String(8), primary_key=True)
    bucket: Mapped[datetime] = mapped_column(TS, primary_key=True)
    rx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    tx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    __table_args__ = (Index("ix_endpoint_app_rollup_gran_bucket", "granularity", "bucket"),)


class EndpointRollupDirty(Base):
    """Earliest sample time per agent that arrived since the last rollup (late, buffered data)."""
    __tablename__ = "endpoint_rollup_dirty"
    agent_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    since: Mapped[datetime] = mapped_column(TS)
    version: Mapped[int] = mapped_column(BigInteger, default=1, server_default="1")  # bumped on every ingest


class EndpointIngestBatch(Base):
    """Batch ids already accepted from an agent: a retried upload is acknowledged but not stored twice."""
    __tablename__ = "endpoint_ingest_batches"
    agent_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    received_at: Mapped[datetime] = now_col(index=True)
    samples: Mapped[int] = mapped_column(Integer, default=0)


class EndpointAgentEvent(Base):
    """Audit trail for agents: enrolment, credential rotation, revocation, config and update changes."""
    __tablename__ = "endpoint_agent_events"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    agent_id: Mapped[int | None] = mapped_column(ForeignKey("endpoint_agents.id", ondelete="SET NULL"), index=True)
    agent_uuid: Mapped[str | None] = mapped_column(String(36))
    ts: Mapped[datetime] = now_col(index=True)
    kind: Mapped[str] = mapped_column(String(32))
    message: Mapped[str] = mapped_column(String(500))
    actor: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict | None] = mapped_column(JSONB)


class DhcpLease(Base):
    """A DHCP lease the administrator imported (for example copied from the router's DHCP client list).

    Leases are hints only: they name hosts and pair an IP with a MAC for hosts that discovery actually
    found. A lease is never treated as proof that a device is online.
    """
    __tablename__ = "dhcp_leases"
    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(64), index=True)
    ip: Mapped[str] = mapped_column(String(64), index=True)
    mac: Mapped[str | None] = mapped_column(String(17), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    router_interface: Mapped[str | None] = mapped_column(String(32))  # the router's own label (LAN1, SSID1, 5G); not a switch port
    connection_type: Mapped[str | None] = mapped_column(String(16))  # wired|wireless when the router says so
    expires_at: Mapped[datetime | None] = mapped_column(TS)
    imported_at: Mapped[datetime] = now_col()
    imported_by: Mapped[str | None] = mapped_column(String(64))
