"""Explicit, local-QA-only account provisioning with an owner-scoped sample portfolio."""

from __future__ import annotations

import json
import os
import secrets
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.orm import Session as OrmSession

from backend.core.database import SessionLocal
from backend.core.security import hash_password, verify_password
from backend.core.util import now
from backend.db.models import (
    Asset,
    AssetLifecycleEvent,
    RefreshSession,
    User,
)
from backend.db.models import (
    Session as LoginSession,
)
from backend.qa.seed import load_qa_data
from backend.services.audit import record_event
from backend.services.lifecycle_notifications import create_lifecycle_notifications

QA_ROLES = (
    ("admin@sam.local", "admin"),
    ("security-admin@sam.local", "security_admin"),
    ("analyst@sam.local", "analyst"),
    ("auditor@sam.local", "auditor"),
    ("application-owner@sam.local", "application_owner"),
)
OWNER_SAMPLE_ASSETS = ("WEB-1042", "WEB-1048", "SRV-2201", "SRV-2233")


def revoke_user_sessions(session: OrmSession, user_id: int) -> None:
    revoked_at = now()
    session.execute(
        update(LoginSession)
        .where(LoginSession.user_id == user_id, LoginSession.revoked_at.is_(None))
        .values(revoked_at=revoked_at)
    )
    session.execute(
        update(RefreshSession)
        .where(RefreshSession.user_id == user_id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=revoked_at)
    )


def _read_credentials(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    if path.is_symlink():
        raise RuntimeError("Local QA credentials path must not be a symbolic link")
    os.chmod(path, 0o600)
    decoded = json.loads(path.read_text(encoding="utf-8"))
    entries = decoded.get("accounts") if isinstance(decoded, dict) else None
    if not isinstance(entries, list):
        raise RuntimeError("Local QA credentials file has an unsupported format")
    credentials: dict[str, str] = {}
    for entry in entries:
        if (
            isinstance(entry, dict)
            and isinstance(entry.get("email"), str)
            and isinstance(entry.get("password"), str)
        ):
            credentials[entry["email"].lower()] = entry["password"]
    return credentials


def _write_credentials(path: Path, accounts: list[dict[str, str]]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    descriptor, temporary_name = tempfile.mkstemp(prefix=".qa-credentials-", dir=path.parent)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(
                {
                    "environment": "local-qa",
                    "generated_at": datetime.now(UTC).isoformat(),
                    "accounts": accounts,
                },
                stream,
                indent=2,
            )
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, path)
        os.chmod(path, 0o600)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)


def provision_local_qa_accounts(
    credentials_path: str | Path, admin_password: str
) -> list[dict[str, str]]:
    """Create five unique QA logins, preserving credentials across repeat local starts."""
    path = Path(credentials_path)
    stored = _read_credentials(path)
    selected: dict[str, str] = {"admin@sam.local": admin_password}
    used_passwords = {admin_password}
    for email, _role in QA_ROLES[1:]:
        password = stored.get(email) or secrets.token_urlsafe(32)
        while password in used_passwords:
            password = secrets.token_urlsafe(32)
        selected[email] = password
        used_passwords.add(password)

    audit_actor = None
    with SessionLocal() as session:
        for email, role in QA_ROLES:
            account_email = email.lower()
            password = selected[account_email]
            user = session.scalar(select(User).where(User.email == account_email))
            if user is not None and user.role != role:
                raise RuntimeError(
                    f"QA account {account_email} already has role {user.role}; refusing to change it"
                )
            created = user is None
            changed = created
            if user is None:
                user = User(
                    email=account_email,
                    password_hash=hash_password(password),
                    role=role,
                    active=True,
                    created_at=now(),
                )
                session.add(user)
                session.flush()
            elif not verify_password(password, user.password_hash):
                user.password_hash = hash_password(password)
                revoke_user_sessions(session, user.id)
                changed = True
            if not user.active:
                user.active = True
                changed = True
            if role == "admin":
                audit_actor = {"id": user.id, "email": user.email, "role": user.role}
            if changed:
                record_event(
                    session,
                    audit_actor,
                    "local_qa.account_provisioned",
                    "user",
                    user.id,
                    {"email": user.email, "role": user.role},
                )
        session.commit()

    load_qa_data()
    with SessionLocal() as session:
        owner = session.scalar(select(User).where(User.email == "application-owner@sam.local"))
        if owner is None or owner.role != "application_owner" or not owner.active:
            raise RuntimeError("Application Owner QA account is unavailable")
        assigned_ids = []
        portfolio_changed = False
        for asset_id in OWNER_SAMPLE_ASSETS:
            asset = session.get(Asset, asset_id)
            if asset is not None and asset.assigned_owner_user_id in {None, owner.id}:
                asset.assigned_owner_user_id = owner.id
                asset.updated_at = now()
                assigned_ids.append(asset.id)
                portfolio_changed = True
                event = session.scalar(
                    select(AssetLifecycleEvent).where(
                        AssetLifecycleEvent.asset_id == asset.id,
                        AssetLifecycleEvent.idempotency_key == f"qa:asset:create:{asset.id}",
                    )
                )
                if event is not None:
                    create_lifecycle_notifications(
                        session,
                        event=event,
                        asset=asset,
                        smtp_configured=False,
                    )
        if portfolio_changed:
            record_event(
                session,
                {"id": owner.id, "email": owner.email, "role": owner.role},
                "local_qa.owner_portfolio_provisioned",
                "user",
                owner.id,
                {"assigned_asset_ids": assigned_ids},
            )
        session.commit()

    account_output = [
        {"email": email, "role": role, "password": selected[email]} for email, role in QA_ROLES
    ]
    _write_credentials(path, account_output)
    return [{"email": email, "role": role} for email, role in QA_ROLES]
