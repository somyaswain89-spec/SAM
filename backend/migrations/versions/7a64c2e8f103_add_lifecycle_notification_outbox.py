"""Add tracked lifecycle notification outbox.

Revision ID: 7a64c2e8f103
Revises: c2f4af2060ac
"""

import sqlalchemy as sa
from alembic import op

revision = "7a64c2e8f103"
down_revision = "c2f4af2060ac"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "lifecycle_notifications",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("event_id", sa.String(80), nullable=False),
        sa.Column("asset_id", sa.String(120), nullable=False),
        sa.Column("recipient", sa.String(320), nullable=True),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error", sa.String(500), nullable=True),
        sa.Column("sent_at", sa.String(40), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["event_id"], ["asset_lifecycle_events.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("event_id", "recipient", name="uq_lifecycle_notification_recipient"),
    )
    op.create_index(
        "ix_lifecycle_notifications_status_created",
        "lifecycle_notifications",
        ["status", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_lifecycle_notifications_status_created", table_name="lifecycle_notifications")
    op.drop_table("lifecycle_notifications")
