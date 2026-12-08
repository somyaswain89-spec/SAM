"""Add compliance control catalogue records and append-only evidence.

Revision ID: c2f4af2060ac
Revises: 0c3aa2995741
"""

import sqlalchemy as sa
from alembic import op

revision = "c2f4af2060ac"
down_revision = "0c3aa2995741"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "compliance_controls",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("framework", sa.String(80), nullable=False),
        sa.Column("control_id", sa.String(120), nullable=False),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("owner", sa.String(320), server_default="", nullable=False),
        sa.Column("status", sa.String(24), server_default="not_assessed", nullable=False),
        sa.Column("updated_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.Column("updated_at", sa.String(40), nullable=False),
        sa.CheckConstraint(
            "status IN ('not_assessed','compliant','partial','non_compliant','not_applicable')",
            name="ck_compliance_control_status",
        ),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("framework", "control_id", name="uq_compliance_framework_control"),
    )
    op.create_index(
        "ix_compliance_framework_status", "compliance_controls", ["framework", "status"]
    )
    op.create_table(
        "compliance_evidence",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("control_id", sa.String(80), nullable=False),
        sa.Column("reference", sa.String(2000), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.String(40), nullable=True),
        sa.Column("recorded_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["control_id"], ["compliance_controls.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["recorded_by"], ["users.id"], ondelete="SET NULL"),
    )
    op.create_index(
        "ix_compliance_evidence_control_created",
        "compliance_evidence",
        ["control_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_compliance_evidence_control_created", table_name="compliance_evidence")
    op.drop_table("compliance_evidence")
    op.drop_index("ix_compliance_framework_status", table_name="compliance_controls")
    op.drop_table("compliance_controls")
