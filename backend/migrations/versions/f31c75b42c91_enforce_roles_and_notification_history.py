"""Enforce five platform roles and retain lifecycle delivery history.

Revision ID: f31c75b42c91
Revises: e4820c9a15bd
"""

import hashlib
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "f31c75b42c91"
down_revision = "e4820c9a15bd"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "user_role_migration_records",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id_at_migration", sa.Integer(), nullable=False),
        sa.Column("email_at_migration", sa.String(320), nullable=False),
        sa.Column("old_role", sa.String(40), nullable=False),
        sa.Column("new_role", sa.String(40), nullable=False),
        sa.Column("was_active", sa.Boolean(), nullable=False),
        sa.Column("is_active_after", sa.Boolean(), nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("migrated_at", sa.String(40), nullable=False),
    )
    bind = op.get_bind()
    viewers = (
        bind.execute(sa.text("SELECT id, email, active FROM users WHERE role = 'viewer'"))
        .mappings()
        .all()
    )
    migrated_at = datetime.now(UTC).isoformat()
    for viewer in viewers:
        bind.execute(
            sa.text(
                "INSERT INTO user_role_migration_records "
                "(user_id_at_migration, email_at_migration, old_role, new_role, "
                "was_active, is_active_after, reason, migrated_at) "
                "VALUES (:user_id, :email, 'viewer', 'auditor', :was_active, FALSE, :reason, :at)"
            ),
            {
                "user_id": viewer["id"],
                "email": viewer["email"],
                "was_active": bool(viewer["active"]),
                "reason": "Legacy Viewer mapped to inactive Auditor pending administrator review; no access is granted by migration.",
                "at": migrated_at,
            },
        )
        bind.execute(
            sa.text("UPDATE users SET role = 'auditor', active = FALSE WHERE id = :user_id"),
            {"user_id": viewer["id"]},
        )

    with op.batch_alter_table("users") as batch:
        batch.create_check_constraint(
            "ck_users_role",
            "role IN ('admin','security_admin','analyst','auditor','application_owner')",
        )

    with op.batch_alter_table("asset_lifecycle_events") as batch:
        batch.add_column(
            sa.Column("source_system", sa.String(80), server_default="SAM", nullable=False)
        )
        batch.add_column(sa.Column("correlation_id", sa.String(80), nullable=True))
        batch.create_index("ix_asset_lifecycle_events_correlation_id", ["correlation_id"])

    existing_history = {
        row[0]
        for row in bind.execute(sa.text("SELECT DISTINCT asset_id FROM asset_lifecycle_events"))
    }
    for asset in bind.execute(sa.text("SELECT id, status, created_at FROM assets")):
        if asset.id in existing_history:
            continue
        digest = hashlib.sha256(asset.id.encode()).hexdigest()
        bind.execute(
            sa.text(
                "INSERT INTO asset_lifecycle_events "
                "(id, asset_id, action, source_system, correlation_id, previous_status, "
                "new_status, reason, actor_id, idempotency_key, created_at) "
                "VALUES (:id, :asset_id, 'baseline', 'SAM', :correlation_id, "
                "'Unregistered', :new_status, :reason, NULL, :idempotency_key, :created_at)"
            ),
            {
                "id": f"baseline:{digest[:40]}",
                "asset_id": asset.id,
                "correlation_id": f"sam:migration:{digest[:40]}",
                "new_status": asset.status,
                "reason": "History baseline captured during migration; earlier lifecycle actions are unavailable.",
                "idempotency_key": f"migration:baseline:{digest[:48]}",
                "created_at": asset.created_at or migrated_at,
            },
        )

    with op.batch_alter_table("lifecycle_notifications") as batch:
        batch.add_column(sa.Column("last_attempt_at", sa.String(40), nullable=True))
        batch.add_column(sa.Column("next_retry_at", sa.String(40), nullable=True))
        batch.add_column(sa.Column("acknowledged_by", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("acknowledged_at", sa.String(40), nullable=True))
        batch.create_foreign_key(
            "fk_lifecycle_notifications_acknowledged_by_users",
            "users",
            ["acknowledged_by"],
            ["id"],
            ondelete="SET NULL",
        )

    op.create_table(
        "lifecycle_notification_attempts",
        sa.Column("id", sa.String(80), primary_key=True),
        sa.Column("notification_id", sa.String(80), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("attempted_at", sa.String(40), nullable=False),
        sa.Column("completed_at", sa.String(40), nullable=True),
        sa.Column("error", sa.String(500), nullable=True),
        sa.Column("provider_reference", sa.String(255), nullable=True),
        sa.ForeignKeyConstraint(
            ["notification_id"], ["lifecycle_notifications.id"], ondelete="CASCADE"
        ),
        sa.UniqueConstraint(
            "notification_id", "attempt_number", name="uq_lifecycle_attempt_number"
        ),
    )
    op.create_index(
        "ix_lifecycle_attempts_notification_time",
        "lifecycle_notification_attempts",
        ["notification_id", "attempted_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_lifecycle_attempts_notification_time", table_name="lifecycle_notification_attempts"
    )
    op.drop_table("lifecycle_notification_attempts")
    with op.batch_alter_table("lifecycle_notifications") as batch:
        batch.drop_constraint(
            "fk_lifecycle_notifications_acknowledged_by_users", type_="foreignkey"
        )
        batch.drop_column("acknowledged_at")
        batch.drop_column("acknowledged_by")
        batch.drop_column("next_retry_at")
        batch.drop_column("last_attempt_at")
    with op.batch_alter_table("asset_lifecycle_events") as batch:
        batch.drop_index("ix_asset_lifecycle_events_correlation_id")
        batch.drop_column("correlation_id")
        batch.drop_column("source_system")
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("ck_users_role", type_="check")
    op.drop_table("user_role_migration_records")
