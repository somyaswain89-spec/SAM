"""Add append-only asset lifecycle event history.

Revision ID: bc13e57a9c20
Revises: a4d8c2e79105
"""

import sqlalchemy as sa
from alembic import op

revision = "bc13e57a9c20"
down_revision = "a4d8c2e79105"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "asset_lifecycle_events",
        sa.Column("id", sa.String(length=80), nullable=False),
        sa.Column("asset_id", sa.String(length=120), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("previous_status", sa.String(length=40), nullable=False),
        sa.Column("new_status", sa.String(length=40), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("actor_id", sa.Integer(), nullable=True),
        sa.Column("idempotency_key", sa.String(length=128), nullable=False),
        sa.Column("created_at", sa.String(length=40), nullable=False),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("asset_id", "idempotency_key", name="uq_lifecycle_asset_idempotency"),
    )
    op.create_index("ix_asset_lifecycle_events_asset_id", "asset_lifecycle_events", ["asset_id"])
    op.create_index(
        "ix_lifecycle_asset_created", "asset_lifecycle_events", ["asset_id", "created_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_lifecycle_asset_created", table_name="asset_lifecycle_events")
    op.drop_index("ix_asset_lifecycle_events_asset_id", table_name="asset_lifecycle_events")
    op.drop_table("asset_lifecycle_events")
