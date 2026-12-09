"""Record the reviewer and time for verified attack relationships.

Revision ID: e4820c9a15bd
Revises: d91e3a43c2f0
"""

import sqlalchemy as sa
from alembic import op

revision = "e4820c9a15bd"
down_revision = "d91e3a43c2f0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("asset_relationships") as batch_op:
        batch_op.add_column(sa.Column("verified_by", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("verified_at", sa.String(40), nullable=True))
        batch_op.create_foreign_key(
            "fk_asset_relationship_verified_by_users",
            "users",
            ["verified_by"],
            ["id"],
            ondelete="SET NULL",
        )


def downgrade() -> None:
    with op.batch_alter_table("asset_relationships") as batch_op:
        batch_op.drop_constraint("fk_asset_relationship_verified_by_users", type_="foreignkey")
        batch_op.drop_column("verified_at")
        batch_op.drop_column("verified_by")
