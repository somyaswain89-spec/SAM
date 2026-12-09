"""Controlled, one-time staging role-account provisioning (never run on startup)."""

from __future__ import annotations

import secrets
from pathlib import Path

from sqlalchemy import select

from backend.core.database import DATABASE_URL, SessionLocal
from backend.core.security import hash_password, verify_password
from backend.core.util import now
from backend.db.models import Asset, User
from backend.qa.accounts import _read_credentials, _write_credentials, revoke_user_sessions
from backend.services.audit import record_event

STAGING_ROLES = (
    ("sam-admin@staging.local", "admin"),
    ("sam-security-admin@staging.local", "security_admin"),
    ("sam-analyst@staging.local", "analyst"),
    ("sam-auditor@staging.local", "auditor"),
    ("sam-application-owner@staging.local", "application_owner"),
)


def provision_staging_accounts(
    credentials_path: str | Path,
    *,
    rotate_existing: bool = False,
    owner_asset_ids: tuple[str, ...] = (),
) -> list[dict[str, str]]:
    """Provision accounts only when called from the staging runtime by an operator."""
    if not DATABASE_URL.startswith("postgresql+"):
        raise RuntimeError("Staging role provisioning requires the configured PostgreSQL database")
    path = Path(credentials_path)
    stored = _read_credentials(path)
    passwords: dict[str, str] = {}
    used: set[str] = set()
    for email, _role in STAGING_ROLES:
        candidate = stored.get(email)
        if candidate is None:
            candidate = secrets.token_urlsafe(32)
        while candidate in used:
            candidate = secrets.token_urlsafe(32)
        passwords[email] = candidate
        used.add(candidate)

    with SessionLocal() as session:
        admin_actor: dict | None = None
        existing_without_saved_secret = []
        users: dict[str, User | None] = {}
        for email, role in STAGING_ROLES:
            account = session.scalar(select(User).where(User.email == email))
            if account is not None and account.role != role:
                raise RuntimeError(
                    f"Staging account {email} already has role {account.role}; refusing reassignment"
                )
            if account is not None and email not in stored and not rotate_existing:
                existing_without_saved_secret.append(email)
            users[email] = account
        if existing_without_saved_secret:
            joined = ", ".join(existing_without_saved_secret)
            raise RuntimeError(
                f"Staging accounts already exist without the selected secure credentials file: {joined}. "
                "Use the original credentials file or explicitly pass --rotate-existing."
            )

        for email, role in STAGING_ROLES:
            password = passwords[email]
            account = users[email]
            created = account is None
            changed = created
            if account is None:
                account = User(
                    email=email,
                    password_hash=hash_password(password),
                    role=role,
                    active=True,
                    created_at=now(),
                )
                session.add(account)
                session.flush()
            elif email not in stored or not verify_password(password, account.password_hash):
                account.password_hash = hash_password(password)
                revoke_user_sessions(session, account.id)
                changed = True
            if not account.active:
                account.active = True
                changed = True
            users[email] = account
            if role == "admin":
                admin_actor = {"id": account.id, "email": account.email, "role": account.role}
            if changed:
                record_event(
                    session,
                    admin_actor,
                    "staging.account_provisioned",
                    "user",
                    account.id,
                    {"email": account.email, "role": account.role},
                )

        owner = users["sam-application-owner@staging.local"]
        if owner is None:
            raise RuntimeError("Application Owner provisioning did not create an account")
        portfolio_changed = False
        for asset_id in owner_asset_ids:
            asset = session.get(Asset, asset_id)
            if asset is None:
                raise RuntimeError(f"Requested Application Owner asset does not exist: {asset_id}")
            if asset.assigned_owner_user_id not in {None, owner.id}:
                raise RuntimeError(f"Asset is already assigned to another owner: {asset_id}")
            if asset.assigned_owner_user_id is None:
                asset.assigned_owner_user_id = owner.id
                asset.updated_at = now()
                portfolio_changed = True
        if portfolio_changed:
            record_event(
                session,
                admin_actor,
                "staging.owner_portfolio_provisioned",
                "user",
                owner.id,
                {"assigned_asset_ids": list(owner_asset_ids)},
            )
        session.commit()

    output = [
        {"email": email, "role": role, "password": passwords[email]}
        for email, role in STAGING_ROLES
    ]
    _write_credentials(path, output)
    return [{"email": email, "role": role} for email, role in STAGING_ROLES]
