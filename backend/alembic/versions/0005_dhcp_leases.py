"""Imported DHCP leases (router DHCP client lists pasted or uploaded by an administrator).

Additive only.

Revision ID: 0005
Revises: 0004
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dhcp_leases",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("source", sa.String(64), nullable=False),
        sa.Column("ip", sa.String(64), nullable=False),
        sa.Column("mac", sa.String(17)),
        sa.Column("hostname", sa.String(255)),
        sa.Column("router_interface", sa.String(32)),
        sa.Column("connection_type", sa.String(16)),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("imported_by", sa.String(64)),
    )
    op.create_index("ix_dhcp_leases_source", "dhcp_leases", ["source"])
    op.create_index("ix_dhcp_leases_ip", "dhcp_leases", ["ip"])
    op.create_index("ix_dhcp_leases_mac", "dhcp_leases", ["mac"])


def downgrade() -> None:
    op.drop_table("dhcp_leases")
