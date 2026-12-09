from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from conftest import QA_PASSWORD
from sqlalchemy import text

from backend.core.database import engine
from backend.core.security import hash_password
from backend.core.util import now


def test_legacy_viewers_are_preserved_but_deactivated_as_auditors(client):
    # Exercise the actual upgrade path from the last pre-role-constraint revision.
    engine.dispose()
    alembic_config = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    command.downgrade(alembic_config, "e4820c9a15bd")
    password_hash = hash_password(QA_PASSWORD)
    with engine.begin() as connection:
        inserted = connection.execute(
            text(
                "INSERT INTO users (email, password_hash, role, active, failed_login_count, "
                "locked_until, created_at) VALUES (:email, :password_hash, 'viewer', TRUE, "
                "0, NULL, :created_at) RETURNING id"
            ),
            {
                "email": "legacy-viewer@sam.local",
                "password_hash": password_hash,
                "created_at": now(),
            },
        ).scalar_one()
        connection.execute(
            text(
                "INSERT INTO assets (id, name, kind, status, created_at, updated_at) "
                "VALUES ('migration-baseline-web', 'baseline.example.test', 'Website', "
                "'Active', :created_at, :created_at)"
            ),
            {"created_at": now()},
        )
    command.upgrade(alembic_config, "head")
    with engine.connect() as connection:
        migrated = (
            connection.execute(
                text("SELECT id, email, password_hash, role, active FROM users WHERE id = :id"),
                {"id": inserted},
            )
            .mappings()
            .one()
        )
        record = (
            connection.execute(
                text(
                    "SELECT user_id_at_migration, email_at_migration, old_role, new_role, "
                    "was_active, is_active_after, reason FROM user_role_migration_records "
                    "WHERE user_id_at_migration = :id"
                ),
                {"id": inserted},
            )
            .mappings()
            .one()
        )
        baseline = (
            connection.execute(
                text(
                    "SELECT action, source_system, previous_status, new_status, reason "
                    "FROM asset_lifecycle_events WHERE asset_id = 'migration-baseline-web'"
                )
            )
            .mappings()
            .one()
        )
    assert migrated["id"] == inserted
    assert migrated["email"] == "legacy-viewer@sam.local"
    assert migrated["password_hash"] == password_hash
    assert migrated["role"] == "auditor"
    assert migrated["active"] in (False, 0)
    assert record["old_role"] == "viewer" and record["new_role"] == "auditor"
    assert record["was_active"] in (True, 1)
    assert record["is_active_after"] in (False, 0)
    assert "pending administrator review" in record["reason"]
    assert baseline["action"] == "baseline"
    assert baseline["source_system"] == "SAM"
    assert baseline["previous_status"] == "Unregistered"
    assert baseline["new_status"] == "Active"
    assert "earlier lifecycle actions are unavailable" in baseline["reason"]
