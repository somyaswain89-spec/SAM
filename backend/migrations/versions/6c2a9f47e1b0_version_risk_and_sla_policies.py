"""Version risk scoring and severity SLA policies.

Revision ID: 6c2a9f47e1b0
Revises: f31c75b42c91
"""

import json
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "6c2a9f47e1b0"
down_revision = "f31c75b42c91"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "sla_policies", sa.Column("warning_days", sa.Integer(), server_default="7", nullable=False)
    )
    op.add_column(
        "sla_policies",
        sa.Column("escalation_days_json", sa.Text(), server_default="[]", nullable=False),
    )
    op.add_column(
        "sla_policies", sa.Column("version", sa.Integer(), server_default="1", nullable=False)
    )
    with op.batch_alter_table("sla_policies") as batch:
        batch.create_check_constraint("ck_sla_policy_warning_days_nonnegative", "warning_days >= 0")
    op.add_column("findings", sa.Column("sla_policy_version", sa.Integer(), nullable=True))

    op.create_table(
        "sla_policy_history",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("severity", sa.String(24), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("remediation_days", sa.Integer(), nullable=False),
        sa.Column("warning_days", sa.Integer(), nullable=False),
        sa.Column("escalation_days_json", sa.Text(), nullable=False),
        sa.Column("change_reason", sa.String(500), nullable=False),
        sa.Column("updated_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("severity", "version", name="uq_sla_policy_history_version"),
    )
    op.create_index(
        "ix_sla_policy_history_severity_version", "sla_policy_history", ["severity", "version"]
    )

    op.create_table(
        "risk_scoring_policy_versions",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("model_name", sa.String(80), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("severity_weights_json", sa.Text(), nullable=False),
        sa.Column("external_exposure_points", sa.Integer(), nullable=False),
        sa.Column("critical_asset_points", sa.Integer(), nullable=False),
        sa.Column("kev_points", sa.Integer(), nullable=False),
        sa.Column("epss_max_points", sa.Integer(), nullable=False),
        sa.Column("age_week_points", sa.Integer(), nullable=False),
        sa.Column("age_max_points", sa.Integer(), nullable=False),
        sa.Column("priority_p1_threshold", sa.Integer(), nullable=False),
        sa.Column("priority_p2_threshold", sa.Integer(), nullable=False),
        sa.Column("priority_p3_threshold", sa.Integer(), nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("change_reason", sa.String(500), nullable=False),
        sa.Column("updated_by", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("model_name", "version", name="uq_risk_scoring_model_version"),
        sa.CheckConstraint("version > 0", name="ck_risk_scoring_version_positive"),
    )
    op.create_index(
        "uq_risk_scoring_policy_active",
        "risk_scoring_policy_versions",
        ["active"],
        unique=True,
        sqlite_where=sa.text("active = 1"),
        postgresql_where=sa.text("active = TRUE"),
    )
    op.create_table(
        "risk_score_history",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("finding_id", sa.String(150), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("priority", sa.String(8), nullable=False),
        sa.Column("model_name", sa.String(80), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("factors_json", sa.Text(), nullable=False),
        sa.Column("observed_at", sa.String(40), nullable=False),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
    )
    op.create_index(
        "ix_risk_score_history_finding_assessed",
        "risk_score_history",
        ["finding_id", "observed_at"],
    )

    bind = op.get_bind()
    stamp = datetime.now(UTC).isoformat()
    for policy in bind.execute(
        sa.text("SELECT severity, remediation_days, updated_by, updated_at FROM sla_policies")
    ):
        bind.execute(
            sa.text(
                "INSERT INTO sla_policy_history (id, severity, version, remediation_days, warning_days, "
                "escalation_days_json, change_reason, updated_by, created_at) "
                "VALUES (:id, :severity, 1, :days, 7, '[]', :reason, :actor, :created)"
            ),
            {
                "id": f"sla-history:{policy.severity}:v1",
                "severity": policy.severity,
                "days": policy.remediation_days,
                "reason": "Baseline policy version captured during migration.",
                "actor": policy.updated_by,
                "created": policy.updated_at or stamp,
            },
        )

    weights = {"Critical": 40, "High": 25, "Medium": 12, "Low": 5, "Informational": 1}
    bind.execute(
        sa.text(
            "INSERT INTO risk_scoring_policy_versions (id, model_name, version, severity_weights_json, "
            "external_exposure_points, critical_asset_points, kev_points, epss_max_points, age_week_points, "
            "age_max_points, priority_p1_threshold, priority_p2_threshold, priority_p3_threshold, active, "
            "change_reason, updated_by, created_at) VALUES (:id, :model, 1, :weights, 20, 15, 10, 10, 1, 15, "
            "70, 45, 20, :active, :reason, NULL, :created)"
        ),
        {
            "id": "sam-heuristic-v2:v1",
            "model": "sam-heuristic-v2",
            "weights": json.dumps(weights, sort_keys=True),
            "active": True,
            "reason": "Initial persisted version of the existing SAM heuristic; retains its scoring weights.",
            "created": stamp,
        },
    )


def downgrade() -> None:
    op.drop_index("ix_risk_score_history_finding_assessed", table_name="risk_score_history")
    op.drop_table("risk_score_history")
    op.drop_index("uq_risk_scoring_policy_active", table_name="risk_scoring_policy_versions")
    op.drop_table("risk_scoring_policy_versions")
    op.drop_index("ix_sla_policy_history_severity_version", table_name="sla_policy_history")
    op.drop_table("sla_policy_history")
    op.drop_column("findings", "sla_policy_version")
    with op.batch_alter_table("sla_policies") as batch:
        batch.drop_constraint("ck_sla_policy_warning_days_nonnegative", type_="check")
    op.drop_column("sla_policies", "version")
    op.drop_column("sla_policies", "escalation_days_json")
    op.drop_column("sla_policies", "warning_days")
