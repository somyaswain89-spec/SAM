"""Add provider-independent CMDB events and conflict tracking.

Revision ID: d91e3a43c2f0
Revises: 7a64c2e8f103
"""

import sqlalchemy as sa
from alembic import op

revision = "d91e3a43c2f0"
down_revision = "7a64c2e8f103"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "compliance_control_assets",
        sa.Column("control_id", sa.String(80), nullable=False),
        sa.Column("asset_id", sa.String(120), nullable=False),
        sa.Column("linked_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["control_id"], ["compliance_controls.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["linked_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("control_id", "asset_id"),
    )
    op.create_index("ix_compliance_control_assets_asset", "compliance_control_assets", ["asset_id"])
    op.create_table(
        "compliance_control_findings",
        sa.Column("control_id", sa.String(80), nullable=False),
        sa.Column("finding_id", sa.String(150), nullable=False),
        sa.Column("linked_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["control_id"], ["compliance_controls.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["linked_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("control_id", "finding_id"),
    )
    op.create_index(
        "ix_compliance_control_findings_finding", "compliance_control_findings", ["finding_id"]
    )
    op.create_table(
        "cmdb_sync_events",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("direction", sa.String(16), nullable=False),
        sa.Column("provider", sa.String(80), nullable=False),
        sa.Column("event_type", sa.String(80), nullable=False),
        sa.Column("asset_id", sa.String(120), nullable=True),
        sa.Column("external_id", sa.String(255), nullable=True),
        sa.Column("idempotency_key", sa.String(128), nullable=False),
        sa.Column("correlation_id", sa.String(80), nullable=False),
        sa.Column("source_system", sa.String(80), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("max_attempts", sa.Integer(), server_default="8", nullable=False),
        sa.Column("last_attempt_at", sa.String(40), nullable=True),
        sa.Column("next_attempt_at", sa.String(40), nullable=True),
        sa.Column("provider_reference", sa.String(255), nullable=True),
        sa.Column("last_error", sa.String(500), nullable=True),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.Column("updated_at", sa.String(40), nullable=False),
        sa.Column("completed_at", sa.String(40), nullable=True),
        sa.CheckConstraint(
            "direction IN ('outbound','inbound')", name="ck_cmdb_sync_event_direction"
        ),
        sa.CheckConstraint(
            "status IN ('queued','running','succeeded','awaiting_configuration',"
            "'retry_scheduled','failed','dead_letter','conflict')",
            name="ck_cmdb_sync_event_status",
        ),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("idempotency_key", name="uq_cmdb_sync_event_idempotency"),
    )
    op.create_index("ix_cmdb_sync_events_status", "cmdb_sync_events", ["status"])
    op.create_index(
        "ix_cmdb_sync_events_status_next", "cmdb_sync_events", ["status", "next_attempt_at"]
    )
    op.create_index(
        "ix_cmdb_sync_events_asset_created", "cmdb_sync_events", ["asset_id", "created_at"]
    )
    op.create_index(
        "ix_cmdb_sync_events_provider_created", "cmdb_sync_events", ["provider", "created_at"]
    )
    op.create_index("ix_cmdb_sync_events_correlation_id", "cmdb_sync_events", ["correlation_id"])

    op.create_table(
        "cmdb_asset_links",
        sa.Column("asset_id", sa.String(120), primary_key=True),
        sa.Column("provider", sa.String(80), nullable=False),
        sa.Column("external_id", sa.String(255), nullable=False),
        sa.Column("external_table", sa.String(120), nullable=True),
        sa.Column("last_cmdb_snapshot", sa.Text(), server_default="{}", nullable=False),
        sa.Column("last_sam_snapshot", sa.Text(), server_default="{}", nullable=False),
        sa.Column("last_synced_at", sa.String(40), nullable=True),
        sa.Column("updated_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("provider", "external_id", name="uq_cmdb_asset_link_external"),
    )
    op.create_index("ix_cmdb_asset_links_provider", "cmdb_asset_links", ["provider"])

    op.create_table(
        "cmdb_reconciliations",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("event_id", sa.String(80), nullable=False),
        sa.Column("asset_id", sa.String(120), nullable=False),
        sa.Column("conflicts", sa.Text(), nullable=False),
        sa.Column("sam_snapshot", sa.Text(), nullable=False),
        sa.Column("cmdb_snapshot", sa.Text(), nullable=False),
        sa.Column("status", sa.String(24), server_default="pending", nullable=False),
        sa.Column("resolution", sa.String(24), nullable=True),
        sa.Column("resolved_by", sa.Integer(), nullable=True),
        sa.Column("resolved_at", sa.String(40), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.CheckConstraint(
            "status IN ('pending','resolved','dismissed')",
            name="ck_cmdb_reconciliation_status",
        ),
        sa.ForeignKeyConstraint(["event_id"], ["cmdb_sync_events.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["resolved_by"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("event_id"),
    )
    op.create_index(
        "ix_cmdb_reconciliation_status_created",
        "cmdb_reconciliations",
        ["status", "created_at"],
    )

    op.create_table(
        "cmdb_sandbox_assets",
        sa.Column("external_id", sa.String(255), primary_key=True),
        sa.Column("payload", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.String(40), nullable=False),
        sa.UniqueConstraint("external_id", name="uq_cmdb_sandbox_external"),
    )


def downgrade() -> None:
    op.drop_index(
        "ix_compliance_control_findings_finding", table_name="compliance_control_findings"
    )
    op.drop_table("compliance_control_findings")
    op.drop_index("ix_compliance_control_assets_asset", table_name="compliance_control_assets")
    op.drop_table("compliance_control_assets")
    op.drop_table("cmdb_sandbox_assets")
    op.drop_index("ix_cmdb_reconciliation_status_created", table_name="cmdb_reconciliations")
    op.drop_table("cmdb_reconciliations")
    op.drop_index("ix_cmdb_asset_links_provider", table_name="cmdb_asset_links")
    op.drop_table("cmdb_asset_links")
    op.drop_index("ix_cmdb_sync_events_correlation_id", table_name="cmdb_sync_events")
    op.drop_index("ix_cmdb_sync_events_provider_created", table_name="cmdb_sync_events")
    op.drop_index("ix_cmdb_sync_events_asset_created", table_name="cmdb_sync_events")
    op.drop_index("ix_cmdb_sync_events_status_next", table_name="cmdb_sync_events")
    op.drop_index("ix_cmdb_sync_events_status", table_name="cmdb_sync_events")
    op.drop_table("cmdb_sync_events")
