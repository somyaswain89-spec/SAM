"""Add configurable severity SLA policies.

Revision ID: e24167ba44f9
Revises: da8c6e14f23b
"""

import sqlalchemy as sa
from alembic import op

revision = "e24167ba44f9"
down_revision = "da8c6e14f23b"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sla_policies",
        sa.Column("severity", sa.String(length=24), primary_key=True),
        sa.Column("remediation_days", sa.Integer(), nullable=False),
        sa.Column("updated_by", sa.Integer(), nullable=True),
        sa.Column("updated_at", sa.String(length=40), nullable=False),
        sa.CheckConstraint("remediation_days > 0", name="ck_sla_policy_days_positive"),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"], ondelete="SET NULL"),
    )


def downgrade() -> None:
    op.drop_table("sla_policies")
