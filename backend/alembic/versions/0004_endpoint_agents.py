"""Endpoint agents: enrolment, interfaces, telemetry (day-partitioned), rollups, audit events.

Additive only: no existing table or column is changed, so 0003 data is untouched and the
previous release keeps working against this schema.

Revision ID: 0004
Revises: 0003
"""
from __future__ import annotations

from datetime import date, timedelta

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None

TS = sa.DateTime(timezone=True)
NOW = sa.text('now()')

PARTITIONED = {
    "endpoint_traffic_samples": """
        ts timestamptz NOT NULL, agent_id integer NOT NULL, interface varchar(128) NOT NULL, interval_s double precision NOT NULL,
        rx_bytes bigint NOT NULL DEFAULT 0, tx_bytes bigint NOT NULL DEFAULT 0, rx_packets bigint NOT NULL DEFAULT 0,
        tx_packets bigint NOT NULL DEFAULT 0, counted boolean NOT NULL DEFAULT true, reset boolean NOT NULL DEFAULT false,
        PRIMARY KEY (ts, agent_id, interface)""",
    "endpoint_category_samples": """
        ts timestamptz NOT NULL, agent_id integer NOT NULL, category varchar(16) NOT NULL, interval_s double precision NOT NULL,
        rx_bytes bigint NOT NULL DEFAULT 0, tx_bytes bigint NOT NULL DEFAULT 0,
        PRIMARY KEY (ts, agent_id, category)""",
    "endpoint_app_traffic": """
        ts timestamptz NOT NULL, agent_id integer NOT NULL, app_key varchar(64) NOT NULL, interval_s double precision NOT NULL,
        app_name varchar(255) NOT NULL, exe_path varchar(1024), pid integer, proc_start bigint, protocol varchar(8) NOT NULL,
        category varchar(16) NOT NULL, rx_bytes bigint NOT NULL DEFAULT 0, tx_bytes bigint NOT NULL DEFAULT 0,
        connections integer NOT NULL DEFAULT 0, top_remote varchar(80), source varchar(16) NOT NULL, confidence varchar(8) NOT NULL,
        PRIMARY KEY (ts, agent_id, app_key)""",
}
INDEX = {"endpoint_traffic_samples": "ix_endpoint_traffic_agent_ts", "endpoint_category_samples": "ix_endpoint_category_agent_ts",
         "endpoint_app_traffic": "ix_endpoint_app_agent_ts"}


def upgrade() -> None:
    op.create_table('endpoint_enrollment_tokens',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('token_hash', sa.String(64), nullable=False, unique=True),
        sa.Column('prefix', sa.String(16), nullable=False),
        sa.Column('label', sa.String(128)),
        sa.Column('created_by', sa.String(64)),
        sa.Column('created_at', TS, server_default=NOW, nullable=False),
        sa.Column('expires_at', TS, nullable=False),
        sa.Column('max_uses', sa.Integer(), nullable=False),
        sa.Column('uses', sa.Integer(), nullable=False),
        sa.Column('last_used_at', TS),
        sa.Column('revoked_at', TS),
    )
    op.create_table('endpoint_agents',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('uuid', sa.String(36), nullable=False, unique=True),
        sa.Column('device_id', sa.Integer(), sa.ForeignKey('devices.id', ondelete='SET NULL')),
        sa.Column('hostname', sa.String(255), nullable=False),
        sa.Column('platform', sa.String(16), nullable=False),
        sa.Column('os_name', sa.String(128)), sa.Column('os_version', sa.String(128)), sa.Column('arch', sa.String(16)),
        sa.Column('agent_version', sa.String(32)), sa.Column('machine_id', sa.String(64)),
        sa.Column('primary_mac', sa.String(17)), sa.Column('primary_ip', sa.String(64)), sa.Column('last_source_ip', sa.String(64)),
        sa.Column('credential_hash', sa.String(64)), sa.Column('prev_credential_hash', sa.String(64)),
        sa.Column('prev_credential_until', TS), sa.Column('credential_issued_at', TS),
        sa.Column('status', sa.String(16), nullable=False),
        sa.Column('enrolled_at', TS, server_default=NOW, nullable=False),
        sa.Column('enrollment_token_id', sa.Integer(), sa.ForeignKey('endpoint_enrollment_tokens.id', ondelete='SET NULL')),
        sa.Column('last_heartbeat', TS), sa.Column('last_metrics_at', TS), sa.Column('last_inventory_at', TS),
        sa.Column('capabilities', postgresql.JSONB()), sa.Column('health', postgresql.JSONB()), sa.Column('inventory', postgresql.JSONB()),
        sa.Column('config_version', sa.Integer(), server_default='1', nullable=False),
        sa.Column('config_override', postgresql.JSONB()), sa.Column('update_status', postgresql.JSONB()),
        sa.Column('current_rx_bps', sa.Float()), sa.Column('current_tx_bps', sa.Float()),
        sa.Column('revoked_at', TS), sa.Column('revoked_by', sa.String(64)), sa.Column('revoke_reason', sa.String(255)),
    )
    op.create_index('ix_endpoint_agents_device_id', 'endpoint_agents', ['device_id'])
    op.create_index('ix_endpoint_agents_primary_mac', 'endpoint_agents', ['primary_mac'])
    op.create_index('ix_endpoint_agents_credential_hash', 'endpoint_agents', ['credential_hash'])
    op.create_index('ix_endpoint_agents_status', 'endpoint_agents', ['status'])

    op.create_table('endpoint_interfaces',
        sa.Column('id', sa.Integer(), primary_key=True),
        sa.Column('agent_id', sa.Integer(), sa.ForeignKey('endpoint_agents.id', ondelete='CASCADE'), nullable=False),
        sa.Column('name', sa.String(128), nullable=False), sa.Column('description', sa.String(255)), sa.Column('mac', sa.String(17)),
        sa.Column('if_type', sa.String(16), nullable=False), sa.Column('counted', sa.Boolean(), nullable=False),
        sa.Column('state', sa.String(16)), sa.Column('speed_mbps', sa.Integer()), sa.Column('mtu', sa.Integer()),
        sa.Column('addresses', postgresql.JSONB()), sa.Column('is_default_route', sa.Boolean(), nullable=False),
        sa.Column('first_seen', TS, server_default=NOW, nullable=False), sa.Column('updated_at', TS, server_default=NOW, nullable=False),
        sa.UniqueConstraint('agent_id', 'name', name='uq_endpoint_interface'),
    )
    op.create_index('ix_endpoint_interfaces_agent_id', 'endpoint_interfaces', ['agent_id'])

    # Raw telemetry: range-partitioned by day. Retention drops whole partitions instead of deleting rows.
    # A DEFAULT partition catches rows for days whose partition the worker has not created yet.
    for table, cols in PARTITIONED.items():
        op.execute(f"CREATE TABLE {table} ({cols}) PARTITION BY RANGE (ts)")
        op.execute(f"CREATE TABLE {table}_default PARTITION OF {table} DEFAULT")
        op.execute(f"CREATE INDEX {INDEX[table]} ON {table} (agent_id, ts)")
        today = date.today()
        for d in range(-1, 4):
            day = today + timedelta(days=d)
            op.execute(f"CREATE TABLE {table}_p{day:%Y%m%d} PARTITION OF {table} FOR VALUES FROM ('{day} 00:00:00+00') TO ('{day + timedelta(days=1)} 00:00:00+00')")

    op.create_table('endpoint_usage_rollups',
        sa.Column('granularity', sa.String(4), primary_key=True), sa.Column('agent_id', sa.Integer(), primary_key=True),
        sa.Column('scope', sa.String(16), primary_key=True), sa.Column('bucket', TS, primary_key=True),
        sa.Column('rx_bytes', sa.BigInteger(), nullable=False), sa.Column('tx_bytes', sa.BigInteger(), nullable=False),
        sa.Column('peak_rx_bps', sa.Float()), sa.Column('peak_tx_bps', sa.Float()), sa.Column('samples', sa.Integer(), nullable=False),
    )
    op.create_index('ix_endpoint_usage_gran_bucket', 'endpoint_usage_rollups', ['granularity', 'bucket'])
    op.create_table('endpoint_app_rollups',
        sa.Column('granularity', sa.String(4), primary_key=True), sa.Column('agent_id', sa.Integer(), primary_key=True),
        sa.Column('app_name', sa.String(255), primary_key=True), sa.Column('category', sa.String(16), primary_key=True),
        sa.Column('protocol', sa.String(8), primary_key=True), sa.Column('bucket', TS, primary_key=True),
        sa.Column('rx_bytes', sa.BigInteger(), nullable=False), sa.Column('tx_bytes', sa.BigInteger(), nullable=False),
    )
    op.create_index('ix_endpoint_app_rollup_gran_bucket', 'endpoint_app_rollups', ['granularity', 'bucket'])
    op.create_table('endpoint_rollup_dirty',
        sa.Column('agent_id', sa.Integer(), primary_key=True), sa.Column('since', TS, nullable=False),
        sa.Column('version', sa.BigInteger(), server_default='1', nullable=False),
    )
    op.create_table('endpoint_ingest_batches',
        sa.Column('agent_id', sa.Integer(), primary_key=True), sa.Column('batch_id', sa.String(64), primary_key=True),
        sa.Column('received_at', TS, server_default=NOW, nullable=False), sa.Column('samples', sa.Integer(), nullable=False),
    )
    op.create_index('ix_endpoint_ingest_batches_received_at', 'endpoint_ingest_batches', ['received_at'])
    op.create_table('endpoint_agent_events',
        sa.Column('id', sa.BigInteger(), primary_key=True),
        sa.Column('agent_id', sa.Integer(), sa.ForeignKey('endpoint_agents.id', ondelete='SET NULL')),
        sa.Column('agent_uuid', sa.String(36)), sa.Column('ts', TS, server_default=NOW, nullable=False),
        sa.Column('kind', sa.String(32), nullable=False), sa.Column('message', sa.String(500), nullable=False),
        sa.Column('actor', sa.String(64)), sa.Column('details', postgresql.JSONB()),
    )
    op.create_index('ix_endpoint_agent_events_agent_id', 'endpoint_agent_events', ['agent_id'])
    op.create_index('ix_endpoint_agent_events_ts', 'endpoint_agent_events', ['ts'])


def downgrade() -> None:
    # Only endpoint-agent tables are removed; everything that existed in 0003 is untouched.
    for t in ('endpoint_agent_events', 'endpoint_ingest_batches', 'endpoint_rollup_dirty', 'endpoint_app_rollups', 'endpoint_usage_rollups',
              *PARTITIONED, 'endpoint_interfaces', 'endpoint_agents', 'endpoint_enrollment_tokens'):
        op.execute(f"DROP TABLE IF EXISTS {t} CASCADE")
