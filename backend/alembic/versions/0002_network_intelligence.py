"""network intelligence: fingerprints, port scans, services, ARP/DNS history, SNMP metrics/VLANs,
topology links, flow records, device baselines. Additive only: no existing column or row is changed or removed.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-01 17:18:03.720333
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('arp_neighbors',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('ip', sa.String(length=64), nullable=False),
    sa.Column('mac', sa.String(length=17), nullable=False),
    sa.Column('family', sa.String(length=5), nullable=False),
    sa.Column('interface', sa.String(length=64), nullable=True),
    sa.Column('vendor', sa.String(length=128), nullable=True),
    sa.Column('state', sa.String(length=16), nullable=True),
    sa.Column('first_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('seen_count', sa.Integer(), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('ip', 'mac', 'interface', name='uq_neighbor_ip_mac_if')
    )
    op.create_index(op.f('ix_arp_neighbors_ip'), 'arp_neighbors', ['ip'], unique=False)
    op.create_index(op.f('ix_arp_neighbors_last_seen'), 'arp_neighbors', ['last_seen'], unique=False)
    op.create_index(op.f('ix_arp_neighbors_mac'), 'arp_neighbors', ['mac'], unique=False)
    op.create_table('dns_servers',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('address', sa.String(length=64), nullable=False),
    sa.Column('name', sa.String(length=128), nullable=True),
    sa.Column('enabled', sa.Boolean(), nullable=False),
    sa.Column('test_name', sa.String(length=253), nullable=False),
    sa.Column('record_type', sa.String(length=8), nullable=False),
    sa.Column('interval_s', sa.Integer(), nullable=False),
    sa.Column('timeout_s', sa.Float(), nullable=False),
    sa.Column('failure_threshold', sa.Integer(), nullable=False),
    sa.Column('last_check', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_status', sa.String(length=16), nullable=True),
    sa.Column('last_ms', sa.Float(), nullable=True),
    sa.Column('consecutive_failures', sa.Integer(), nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('address')
    )
    op.create_table('fingerprints',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('ip', sa.String(length=64), nullable=False),
    sa.Column('mac', sa.String(length=17), nullable=True),
    sa.Column('device_type', sa.String(length=32), nullable=False),
    sa.Column('type_confidence', sa.Integer(), nullable=False),
    sa.Column('type_source', sa.String(length=128), nullable=True),
    sa.Column('os_family', sa.String(length=32), nullable=True),
    sa.Column('os_name', sa.String(length=128), nullable=True),
    sa.Column('os_version', sa.String(length=64), nullable=True),
    sa.Column('os_confidence', sa.Integer(), nullable=False),
    sa.Column('os_source', sa.String(length=64), nullable=True),
    sa.Column('ttl', sa.Integer(), nullable=True),
    sa.Column('evidence', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('candidates', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('ip')
    )
    op.create_table('neighbor_snapshots',
    sa.Column('ts', sa.DateTime(timezone=True), nullable=False),
    sa.Column('total', sa.Integer(), nullable=False),
    sa.Column('reachable', sa.Integer(), nullable=False),
    sa.Column('stale', sa.Integer(), nullable=False),
    sa.Column('failed', sa.Integer(), nullable=False),
    sa.Column('ipv4', sa.Integer(), nullable=False),
    sa.Column('ipv6', sa.Integer(), nullable=False),
    sa.Column('new_pairs', sa.Integer(), nullable=False),
    sa.PrimaryKeyConstraint('ts')
    )
    op.create_table('topology_links',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('a_node', sa.String(length=96), nullable=False),
    sa.Column('a_port', sa.String(length=128), nullable=True),
    sa.Column('b_node', sa.String(length=96), nullable=False),
    sa.Column('b_port', sa.String(length=128), nullable=True),
    sa.Column('kind', sa.String(length=16), nullable=False),
    sa.Column('confidence', sa.String(length=12), nullable=False),
    sa.Column('evidence', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('first_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('a_node', 'b_node', 'kind', name='uq_topology_link')
    )
    op.create_index(op.f('ix_topology_links_a_node'), 'topology_links', ['a_node'], unique=False)
    op.create_index(op.f('ix_topology_links_b_node'), 'topology_links', ['b_node'], unique=False)
    op.create_table('dns_checks',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('server_id', sa.Integer(), nullable=False),
    sa.Column('ts', sa.DateTime(timezone=True), nullable=False),
    sa.Column('query', sa.String(length=253), nullable=False),
    sa.Column('rtype', sa.String(length=8), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('ok', sa.Boolean(), nullable=False),
    sa.Column('response_ms', sa.Float(), nullable=True),
    sa.Column('answers', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['server_id'], ['dns_servers.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_dns_checks_server_ts', 'dns_checks', ['server_id', 'ts'], unique=False)
    op.create_table('flow_exporters',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('address', sa.String(length=64), nullable=False),
    sa.Column('protocol', sa.String(length=16), nullable=False),
    sa.Column('sampling_rate', sa.Integer(), nullable=True),
    sa.Column('first_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('packets', sa.BigInteger(), nullable=False),
    sa.Column('flows', sa.BigInteger(), nullable=False),
    sa.Column('device_id', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['device_id'], ['devices.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('address')
    )
    op.create_table('port_scans',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('target', sa.String(length=64), nullable=False),
    sa.Column('device_id', sa.Integer(), nullable=True),
    sa.Column('profile', sa.String(length=16), nullable=False),
    sa.Column('ports_spec', sa.Text(), nullable=False),
    sa.Column('service_detection', sa.Boolean(), nullable=False),
    sa.Column('status', sa.String(length=16), nullable=False),
    sa.Column('progress', sa.Float(), nullable=False),
    sa.Column('phase', sa.String(length=64), nullable=True),
    sa.Column('total_ports', sa.Integer(), nullable=False),
    sa.Column('scanned_ports', sa.Integer(), nullable=False),
    sa.Column('open_ports', sa.Integer(), nullable=False),
    sa.Column('closed_ports', sa.Integer(), nullable=False),
    sa.Column('filtered_ports', sa.Integer(), nullable=False),
    sa.Column('cancel_requested', sa.Boolean(), nullable=False),
    sa.Column('triggered_by', sa.String(length=64), nullable=True),
    sa.Column('created_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('finished_at', sa.DateTime(timezone=True), nullable=True),
    sa.Column('error', sa.Text(), nullable=True),
    sa.Column('warnings', postgresql.ARRAY(sa.String()), nullable=True),
    sa.Column('summary', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.ForeignKeyConstraint(['device_id'], ['devices.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_port_scans_created_at'), 'port_scans', ['created_at'], unique=False)
    op.create_index(op.f('ix_port_scans_device_id'), 'port_scans', ['device_id'], unique=False)
    op.create_index(op.f('ix_port_scans_status'), 'port_scans', ['status'], unique=False)
    op.create_index(op.f('ix_port_scans_target'), 'port_scans', ['target'], unique=False)
    op.create_table('snmp_metrics',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('device_id', sa.Integer(), nullable=False),
    sa.Column('ts', sa.DateTime(timezone=True), nullable=False),
    sa.Column('cpu_pct', sa.Float(), nullable=True),
    sa.Column('mem_total', sa.BigInteger(), nullable=True),
    sa.Column('mem_used', sa.BigInteger(), nullable=True),
    sa.Column('mem_pct', sa.Float(), nullable=True),
    sa.Column('source', sa.String(length=32), nullable=True),
    sa.ForeignKeyConstraint(['device_id'], ['devices.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_snmp_metrics_dev_ts', 'snmp_metrics', ['device_id', 'ts'], unique=False)
    op.create_table('snmp_vlans',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('device_id', sa.Integer(), nullable=False),
    sa.Column('vlan_id', sa.Integer(), nullable=False),
    sa.Column('name', sa.String(length=128), nullable=True),
    sa.Column('status', sa.String(length=16), nullable=True),
    sa.Column('untagged_ports', postgresql.ARRAY(sa.String()), nullable=True),
    sa.Column('source', sa.String(length=16), nullable=True),
    sa.Column('seen_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['device_id'], ['devices.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_snmp_vlans_device_id'), 'snmp_vlans', ['device_id'], unique=False)
    op.create_table('flow_minutes',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('ts', sa.DateTime(timezone=True), nullable=False),
    sa.Column('exporter_id', sa.Integer(), nullable=False),
    sa.Column('src_ip', sa.String(length=64), nullable=False),
    sa.Column('dst_ip', sa.String(length=64), nullable=False),
    sa.Column('protocol', sa.Integer(), nullable=False),
    sa.Column('port', sa.Integer(), nullable=False),
    sa.Column('bytes', sa.BigInteger(), nullable=False),
    sa.Column('packets', sa.BigInteger(), nullable=False),
    sa.Column('flows', sa.Integer(), nullable=False),
    sa.ForeignKeyConstraint(['exporter_id'], ['flow_exporters.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('ts', 'exporter_id', 'src_ip', 'dst_ip', 'protocol', 'port', name='uq_flow_minute')
    )
    op.create_index(op.f('ix_flow_minutes_dst_ip'), 'flow_minutes', ['dst_ip'], unique=False)
    op.create_index(op.f('ix_flow_minutes_src_ip'), 'flow_minutes', ['src_ip'], unique=False)
    op.create_index(op.f('ix_flow_minutes_ts'), 'flow_minutes', ['ts'], unique=False)
    op.create_table('port_changes',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('ip', sa.String(length=64), nullable=False),
    sa.Column('device_id', sa.Integer(), nullable=True),
    sa.Column('protocol', sa.String(length=4), nullable=False),
    sa.Column('port', sa.Integer(), nullable=False),
    sa.Column('change', sa.String(length=24), nullable=False),
    sa.Column('old_state', sa.String(length=16), nullable=True),
    sa.Column('new_state', sa.String(length=16), nullable=True),
    sa.Column('old_service', sa.String(length=160), nullable=True),
    sa.Column('new_service', sa.String(length=160), nullable=True),
    sa.Column('in_baseline', sa.Boolean(), nullable=True),
    sa.Column('scan_id', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['device_id'], ['devices.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['scan_id'], ['port_scans.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_port_changes_device_id'), 'port_changes', ['device_id'], unique=False)
    op.create_index(op.f('ix_port_changes_ip'), 'port_changes', ['ip'], unique=False)
    op.create_index(op.f('ix_port_changes_ts'), 'port_changes', ['ts'], unique=False)
    op.create_table('port_results',
    sa.Column('id', sa.BigInteger(), nullable=False),
    sa.Column('scan_id', sa.Integer(), nullable=False),
    sa.Column('ip', sa.String(length=64), nullable=False),
    sa.Column('port', sa.Integer(), nullable=False),
    sa.Column('protocol', sa.String(length=4), nullable=False),
    sa.Column('state', sa.String(length=16), nullable=False),
    sa.Column('service', sa.String(length=64), nullable=True),
    sa.Column('product', sa.String(length=128), nullable=True),
    sa.Column('version', sa.String(length=64), nullable=True),
    sa.Column('method', sa.String(length=32), nullable=True),
    sa.Column('response_ms', sa.Float(), nullable=True),
    sa.Column('extra', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('ts', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.ForeignKeyConstraint(['scan_id'], ['port_scans.id'], ondelete='CASCADE'),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_port_results_scan_id'), 'port_results', ['scan_id'], unique=False)
    op.create_table('services',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('ip', sa.String(length=64), nullable=False),
    sa.Column('device_id', sa.Integer(), nullable=True),
    sa.Column('protocol', sa.String(length=4), nullable=False),
    sa.Column('port', sa.Integer(), nullable=False),
    sa.Column('state', sa.String(length=16), nullable=False),
    sa.Column('service', sa.String(length=64), nullable=True),
    sa.Column('product', sa.String(length=128), nullable=True),
    sa.Column('version', sa.String(length=64), nullable=True),
    sa.Column('banner', sa.String(length=512), nullable=True),
    sa.Column('tls', postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    sa.Column('baseline', sa.Boolean(), nullable=False),
    sa.Column('first_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('last_seen', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
    sa.Column('last_change', sa.DateTime(timezone=True), nullable=True),
    sa.Column('last_scan_id', sa.Integer(), nullable=True),
    sa.ForeignKeyConstraint(['device_id'], ['devices.id'], ondelete='SET NULL'),
    sa.ForeignKeyConstraint(['last_scan_id'], ['port_scans.id'], ondelete='SET NULL'),
    sa.PrimaryKeyConstraint('id'),
    sa.UniqueConstraint('ip', 'protocol', 'port', name='uq_service_ip_proto_port')
    )
    op.create_index(op.f('ix_services_device_id'), 'services', ['device_id'], unique=False)
    op.create_index(op.f('ix_services_ip'), 'services', ['ip'], unique=False)
    op.add_column('devices', sa.Column('snmp_failures', sa.Integer(), server_default='0', nullable=False))
    op.add_column('devices', sa.Column('hostname', sa.String(length=255), nullable=True))
    op.add_column('devices', sa.Column('os_family', sa.String(length=32), nullable=True))
    op.add_column('devices', sa.Column('os_name', sa.String(length=128), nullable=True))
    op.add_column('devices', sa.Column('os_version', sa.String(length=64), nullable=True))
    op.add_column('devices', sa.Column('os_confidence', sa.Integer(), nullable=True))
    op.add_column('devices', sa.Column('os_source', sa.String(length=64), nullable=True))
    op.add_column('devices', sa.Column('type_confidence', sa.Integer(), nullable=True))
    op.add_column('devices', sa.Column('type_source', sa.String(length=128), nullable=True))
    op.add_column('devices', sa.Column('type_locked', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('devices', sa.Column('excluded', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('devices', sa.Column('port_scan_profile', sa.String(length=16), nullable=True))
    op.add_column('devices', sa.Column('port_scan_interval_h', sa.Integer(), nullable=True))
    op.add_column('devices', sa.Column('last_port_scan_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('discovered_hosts', sa.Column('type_confidence', sa.Integer(), nullable=True))
    op.add_column('discovered_hosts', sa.Column('os_family', sa.String(length=32), nullable=True))
    op.add_column('discovered_hosts', sa.Column('ttl', sa.Integer(), nullable=True))
    op.add_column('ip_addresses', sa.Column('approved', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('ip_addresses', sa.Column('approved_by', sa.String(length=64), nullable=True))
    op.add_column('ip_addresses', sa.Column('approved_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('ip_addresses', sa.Column('excluded', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('ip_addresses', sa.Column('os_family', sa.String(length=32), nullable=True))
    op.add_column('ip_addresses', sa.Column('type_confidence', sa.Integer(), nullable=True))
    op.add_column('subnets', sa.Column('dhcp_start', sa.String(length=64), nullable=True))
    op.add_column('subnets', sa.Column('dhcp_end', sa.String(length=64), nullable=True))
    op.add_column('subnets', sa.Column('dhcp_server', sa.String(length=64), nullable=True))
    op.add_column('subnets', sa.Column('domain', sa.String(length=255), nullable=True))


def downgrade() -> None:
    # Intentionally not reversible: dropping these tables/columns would delete collected data.
    raise RuntimeError("0002 is additive and is not downgraded automatically, to protect collected data")
