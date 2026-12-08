"""Add application owner role and asset assignment link.

Revision ID: da8c6e14f23b
Revises: bc13e57a9c20
"""

import sqlalchemy as sa
from alembic import op

revision = "da8c6e14f23b"
down_revision = "bc13e57a9c20"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("assets") as batch:
        batch.add_column(sa.Column("assigned_owner_user_id", sa.Integer(), nullable=True))
        batch.create_foreign_key(
            "fk_assets_assigned_owner_user_id_users",
            "users",
            ["assigned_owner_user_id"],
            ["id"],
            ondelete="SET NULL",
        )
        batch.create_index("ix_assets_assigned_owner_user_id", ["assigned_owner_user_id"])


def downgrade() -> None:
    with op.batch_alter_table("assets") as batch:
        batch.drop_index("ix_assets_assigned_owner_user_id")
        batch.drop_constraint("fk_assets_assigned_owner_user_id_users", type_="foreignkey")
        batch.drop_column("assigned_owner_user_id")
