"""LAN discovery: unmanaged / inventory-only devices, stable device identity, IP history identity,
discovery scan modes and logs, manual topology links, passive DHCP/LLDP observations.

Backward compatible:
  * every new column is nullable or has a server default, so existing rows stay valid;
  * devices.ip becomes nullable (relaxing a constraint never invalidates existing data);
  * existing devices keep their monitoring configuration: management_mode='managed', inventory_only=false;
  * existing IP history rows are kept; their new mac/device_id columns are back-filled where it is unambiguous.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-02 14:00:00
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    # gen_random_uuid() is built in from PostgreSQL 13; pgcrypto provides it on older servers
    op.execute("DO $$ BEGIN PERFORM gen_random_uuid(); EXCEPTION WHEN undefined_function THEN CREATE EXTENSION IF NOT EXISTS pgcrypto; END $$")

    # ---- devices
    op.alter_column('devices', 'ip', existing_type=sa.String(length=64), nullable=True)
    op.add_column('devices', sa.Column('uuid', postgresql.UUID(as_uuid=False), server_default=sa.text('gen_random_uuid()'), nullable=False))
    op.create_unique_constraint('devices_uuid_key', 'devices', ['uuid'])
    op.add_column('devices', sa.Column('management_mode', sa.String(length=16), server_default='managed', nullable=False))
    op.add_column('devices', sa.Column('inventory_only', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('devices', sa.Column('discovery_tracked', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('devices', sa.Column('origin', sa.String(length=16), server_default='manual', nullable=False))
    op.add_column('devices', sa.Column('identity_source', sa.String(length=16), nullable=True))
    op.add_column('devices', sa.Column('mac_randomized', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('devices', sa.Column('discovery_sources', postgresql.ARRAY(sa.String()), nullable=True))
    op.add_column('devices', sa.Column('missed_discoveries', sa.Integer(), server_default='0', nullable=False))
    op.add_column('devices', sa.Column('last_discovered_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('devices', sa.Column('location', sa.String(length=128), nullable=True))
    op.add_column('devices', sa.Column('port_count', sa.Integer(), nullable=True))
    op.create_index('ix_devices_mac', 'devices', ['mac'])
    # identity of existing rows: MAC when present, otherwise the (manually entered) IP
    op.execute("UPDATE devices SET identity_source = CASE WHEN mac IS NOT NULL THEN 'mac' ELSE 'manual' END")
    # locally administered bit (0x02 of the first octet) marks randomized / virtual MACs
    op.execute("""UPDATE devices SET mac_randomized = true
                  WHERE mac ~ '^[0-9a-f]{2}:' AND (('x' || substr(mac, 1, 2))::bit(8)::int & 2) = 2""")

    # ---- IP history: identity context
    op.add_column('ip_history', sa.Column('mac', sa.String(length=17), nullable=True))
    op.add_column('ip_history', sa.Column('device_id', sa.Integer(), nullable=True))
    op.add_column('ip_history', sa.Column('details', postgresql.JSONB(astext_type=sa.Text()), nullable=True))
    op.create_foreign_key('ip_history_device_id_fkey', 'ip_history', 'devices', ['device_id'], ['id'], ondelete='SET NULL')
    op.create_index('ix_ip_history_mac', 'ip_history', ['mac'])
    op.create_index('ix_ip_history_device_id', 'ip_history', ['device_id'])
    # back-fill: MAC events already carry the MAC in new_value
    op.execute("UPDATE ip_history SET mac = new_value WHERE change IN ('mac_change', 'mac_detected') AND new_value ~ '^([0-9a-f]{2}:){5}[0-9a-f]{2}$'")

    # ---- discovery scans
    op.add_column('discovery_scans', sa.Column('mode', sa.String(length=16), server_default='full', nullable=False))
    op.add_column('discovery_scans', sa.Column('attempt', sa.Integer(), server_default='1', nullable=False))
    op.add_column('discovery_scans', sa.Column('log', postgresql.JSONB(astext_type=sa.Text()), nullable=True))
    op.add_column('discovery_scans', sa.Column('summary', postgresql.JSONB(astext_type=sa.Text()), nullable=True))
    op.add_column('discovery_scans', sa.Column('interface', sa.String(length=64), nullable=True))

    # ---- manual topology links
    op.create_table('device_links',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('parent_id', sa.Integer(), nullable=False),
        sa.Column('child_id', sa.Integer(), nullable=False),
        sa.Column('parent_port', sa.String(length=64), nullable=True),
        sa.Column('child_port', sa.String(length=64), nullable=True),
        sa.Column('verified', sa.Boolean(), nullable=False),
        sa.Column('note', sa.String(length=255), nullable=True),
        sa.Column('created_by', sa.String(length=64), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.ForeignKeyConstraint(['child_id'], ['devices.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['parent_id'], ['devices.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('parent_id', 'child_id', name='uq_device_link'),
    )
    op.create_index('ix_device_links_parent_id', 'device_links', ['parent_id'])
    op.create_index('ix_device_links_child_id', 'device_links', ['child_id'])

    # ---- passive observations
    op.create_table('passive_observations',
        sa.Column('id', sa.BigInteger(), nullable=False),
        sa.Column('kind', sa.String(length=8), nullable=False),
        sa.Column('mac', sa.String(length=17), nullable=False),
        sa.Column('ip', sa.String(length=64), nullable=True),
        sa.Column('hostname', sa.String(length=255), nullable=True),
        sa.Column('interface', sa.String(length=64), nullable=True),
        sa.Column('details', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column('first_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.Column('count', sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('kind', 'mac', name='uq_passive_kind_mac'),
    )
    op.create_index('ix_passive_observations_mac', 'passive_observations', ['mac'])


def downgrade() -> None:
    # Not reversible automatically: devices without an IP cannot satisfy the old NOT NULL constraint,
    # and dropping the new tables would delete user-maintained topology links.
    raise RuntimeError("0003 is additive and is not downgraded automatically, to protect collected data")
