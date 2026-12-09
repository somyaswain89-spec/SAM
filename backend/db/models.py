"""Relational persistence model. Public API contracts live in backend/schemas."""

from __future__ import annotations

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.db.base import Base


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('admin','security_admin','analyst','auditor','application_owner')",
            name="ck_users_role",
        ),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(512))
    role: Mapped[str] = mapped_column(String(40), default="analyst", server_default="analyst")
    active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40))


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint("kind IN ('Website','Server')", name="ck_assets_kind"),
        CheckConstraint(
            "compliance IS NULL OR (compliance >= 0 AND compliance <= 100)",
            name="ck_assets_compliance",
        ),
        Index("ix_assets_kind_class_status", "kind", "classification", "status"),
    )
    id: Mapped[str] = mapped_column(String(120), primary_key=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    kind: Mapped[str] = mapped_column(String(20))
    classification: Mapped[str] = mapped_column(
        String(40), default="Unknown", server_default="Unknown"
    )
    owner: Mapped[str] = mapped_column(String(255), default="", server_default="")
    assigned_owner_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    environment: Mapped[str] = mapped_column(
        String(80), default="Unknown", server_default="Unknown"
    )
    criticality: Mapped[str] = mapped_column(String(20), default="Medium", server_default="Medium")
    compliance: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String(40), default="Active", server_default="Active")
    waf: Mapped[str | None] = mapped_column(String(40), nullable=True)
    source: Mapped[str] = mapped_column(String(80), default="manual", server_default="manual")
    source_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    attributes: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    created_at: Mapped[str] = mapped_column(String(40))
    updated_at: Mapped[str] = mapped_column(String(40))
    findings: Mapped[list[Finding]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )


class AssetLifecycleEvent(Base):
    """Append-only record of an authorized asset lifecycle transition."""

    __tablename__ = "asset_lifecycle_events"
    __table_args__ = (
        UniqueConstraint("asset_id", "idempotency_key", name="uq_lifecycle_asset_idempotency"),
        Index("ix_lifecycle_asset_created", "asset_id", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="RESTRICT"), index=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    source_system: Mapped[str] = mapped_column(String(80), default="SAM", server_default="SAM")
    correlation_id: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    previous_status: Mapped[str] = mapped_column(String(40), nullable=False)
    new_status: Mapped[str] = mapped_column(String(40), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class LifecycleNotification(Base):
    """Transactional notification outbox entry for an asset lifecycle event."""

    __tablename__ = "lifecycle_notifications"
    __table_args__ = (
        UniqueConstraint("event_id", "recipient", name="uq_lifecycle_notification_recipient"),
        Index("ix_lifecycle_notifications_status_created", "status", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("asset_lifecycle_events.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[str] = mapped_column(
        ForeignKey("assets.id", ondelete="RESTRICT"), nullable=False
    )
    recipient: Mapped[str | None] = mapped_column(String(320), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_attempt_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    next_retry_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    sent_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    acknowledged_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    acknowledged_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class LifecycleNotificationAttempt(Base):
    """Append-only provider delivery attempt history for one lifecycle notification."""

    __tablename__ = "lifecycle_notification_attempts"
    __table_args__ = (
        UniqueConstraint("notification_id", "attempt_number", name="uq_lifecycle_attempt_number"),
        Index("ix_lifecycle_attempts_notification_time", "notification_id", "attempted_at"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    notification_id: Mapped[str] = mapped_column(
        ForeignKey("lifecycle_notifications.id", ondelete="CASCADE"), nullable=False
    )
    attempt_number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    attempted_at: Mapped[str] = mapped_column(String(40), nullable=False)
    completed_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    provider_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)


class SlaPolicy(Base):
    __tablename__ = "sla_policies"
    __table_args__ = (
        CheckConstraint("remediation_days > 0", name="ck_sla_policy_days_positive"),
        CheckConstraint("warning_days >= 0", name="ck_sla_policy_warning_days_nonnegative"),
    )

    severity: Mapped[str] = mapped_column(String(24), primary_key=True)
    remediation_days: Mapped[int] = mapped_column(Integer, nullable=False)
    warning_days: Mapped[int] = mapped_column(Integer, default=7, server_default="7")
    escalation_days_json: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")
    version: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class SlaPolicyHistory(Base):
    __tablename__ = "sla_policy_history"
    __table_args__ = (
        UniqueConstraint("severity", "version", name="uq_sla_policy_history_version"),
        Index("ix_sla_policy_history