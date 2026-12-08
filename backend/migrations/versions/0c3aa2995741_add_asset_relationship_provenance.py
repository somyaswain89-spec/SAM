"""Persist attack path asset relationships with provenance.

Revision ID: 0c3aa2995741
Revises: e24167ba44f9
"""

import sqlalchemy as sa
from alembic import op

revision = "0c3aa2995741"
down_revision = "e24167ba44f9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "asset_relationships",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("from_asset_id", sa.String(120), nullable=False),
        sa.Column("to_asset_id", sa.String(120), nullable=False),
        sa.Column("relationship", sa.String(80), nullable=False),
        sa.Column("provenance", sa.String(24), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("created_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.CheckConstraint("from_asset_id <> to_asset_id", name="ck_asset_relationship_not_self"),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name="ck_asset_relationship_confidence"
        ),
        sa.ForeignKeyConstraint(["from_asset_id"], ["assets.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["to_asset_id"], ["assets.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint(
            "from_asset_id", "to_asset_id", "relationship", name="uq_asset_relationship"
        ),
    )
    op.create_index(
        "ix_asset_relationship_from_to", "asset_relationships", ["from_asset_id", "to_asset_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_asset_relationship_from_to", table_name="asset_relationships")
    op.drop_table("asset_relationships")
