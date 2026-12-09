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
        Index("ix_sla_policy_history_severity_version", "severity", "version"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    remediation_days: Mapped[int] = mapped_column(Integer, nullable=False)
    warning_days: Mapped[int] = mapped_column(Integer, nullable=False)
    escalation_days_json: Mapped[str] = mapped_column(Text, nullable=False)
    change_reason: Mapped[str] = mapped_column(String(500), nullable=False)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class RiskScoringPolicyVersion(Base):
    __tablename__ = "risk_scoring_policy_versions"
    __table_args__ = (
        UniqueConstraint("model_name", "version", name="uq_risk_scoring_model_version"),
        CheckConstraint("version > 0", name="ck_risk_scoring_version_positive"),
        Index(
            "uq_risk_scoring_policy_active",
            "active",
            unique=True,
            sqlite_where=text("active = 1"),
            postgresql_where=text("active = TRUE"),
        ),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    model_name: Mapped[str] = mapped_column(String(80), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    severity_weights_json: Mapped[str] = mapped_column(Text, nullable=False)
    external_exposure_points: Mapped[int] = mapped_column(Integer, nullable=False)
    critical_asset_points: Mapped[int] = mapped_column(Integer, nullable=False)
    kev_points: Mapped[int] = mapped_column(Integer, nullable=False)
    epss_max_points: Mapped[int] = mapped_column(Integer, nullable=False)
    age_week_points: Mapped[int] = mapped_column(Integer, nullable=False)
    age_max_points: Mapped[int] = mapped_column(Integer, nullable=False)
    priority_p1_threshold: Mapped[int] = mapped_column(Integer, nullable=False)
    priority_p2_threshold: Mapped[int] = mapped_column(Integer, nullable=False)
    priority_p3_threshold: Mapped[int] = mapped_column(Integer, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, server_default="1")
    change_reason: Mapped[str] = mapped_column(String(500), nullable=False)
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class RiskScoreHistory(Base):
    __tablename__ = "risk_score_history"
    __table_args__ = (Index("ix_risk_score_history_finding_assessed", "finding_id", "observed_at"),)

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"))
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    priority: Mapped[str] = mapped_column(String(8), nullable=False)
    model_name: Mapped[str] = mapped_column(String(80), nullable=False)
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    factors_json: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[str] = mapped_column(String(40), nullable=False)


class AssetRelationship(Base):
    __tablename__ = "asset_relationships"
    __table_args__ = (
        UniqueConstraint(
            "from_asset_id", "to_asset_id", "relationship", name="uq_asset_relationship"
        ),
        CheckConstraint("from_asset_id <> to_asset_id", name="ck_asset_relationship_not_self"),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name="ck_asset_relationship_confidence"
        ),
        Index("ix_asset_relationship_from_to", "from_asset_id", "to_asset_id"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    from_asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="RESTRICT"))
    to_asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="RESTRICT"))
    relationship: Mapped[str] = mapped_column(String(80), nullable=False)
    provenance: Mapped[str] = mapped_column(String(24), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    verified_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    verified_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class ComplianceControl(Base):
    __tablename__ = "compliance_controls"
    __table_args__ = (
        UniqueConstraint("framework", "control_id", name="uq_compliance_framework_control"),
        CheckConstraint(
            "status IN ('not_assessed','compliant','partial','non_compliant','not_applicable')",
            name="ck_compliance_control_status",
        ),
        Index("ix_compliance_framework_status", "framework", "status"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    framework: Mapped[str] = mapped_column(String(80), nullable=False)
    control_id: Mapped[str] = mapped_column(String(120), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    owner: Mapped[str] = mapped_column(String(320), default="", server_default="")
    status: Mapped[str] = mapped_column(
        String(24), default="not_assessed", server_default="not_assessed"
    )
    updated_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class ComplianceEvidence(Base):
    __tablename__ = "compliance_evidence"
    __table_args__ = (Index("ix_compliance_evidence_control_created", "control_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    control_id: Mapped[str] = mapped_column(
        ForeignKey("compliance_controls.id", ondelete="CASCADE"), nullable=False
    )
    reference: Mapped[str] = mapped_column(String(2000), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    recorded_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class ComplianceControlAsset(Base):
    __tablename__ = "compliance_control_assets"
    __table_args__ = (Index("ix_compliance_control_assets_asset", "asset_id"),)

    control_id: Mapped[str] = mapped_column(
        ForeignKey("compliance_controls.id", ondelete="CASCADE"), primary_key=True
    )
    asset_id: Mapped[str] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), primary_key=True
    )
    linked_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class ComplianceControlFinding(Base):
    __tablename__ = "compliance_control_findings"
    __table_args__ = (Index("ix_compliance_control_findings_finding", "finding_id"),)

    control_id: Mapped[str] = mapped_column(
        ForeignKey("compliance_controls.id", ondelete="CASCADE"), primary_key=True
    )
    finding_id: Mapped[str] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    linked_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("source", "source_finding_id", "asset_id", name="uq_findings_source_ref"),
        Index("ix_findings_asset_state_severity_due", "asset_id", "state", "severity", "due_at"),
    )
    id: Mapped[str] = mapped_column(String(150), primary_key=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(80), default="manual", server_default="manual")
    source_finding_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    title: Mapped[str] = mapped_column(String(500))
    cve: Mapped[str | None] = mapped_column(String(40), nullable=True)
    severity: Mapped[str] = mapped_column(String(24))
    state: Mapped[str] = mapped_column(String(40), default="Open", server_default="Open")
    first_seen: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_seen: Mapped[str | None] = mapped_column(String(40), nullable=True)
    due_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    sla_policy_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    created_at: Mapped[str] = mapped_column(String(40))
    updated_at: Mapped[str] = mapped_column(String(40))
    asset: Mapped[Asset] = relationship(back_populates="findings")
    cve_links: Mapped[list[FindingCVE]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class FindingCVE(Base):
    """Normalized CVE references attached to a provider or manually created finding."""

    __tablename__ = "finding_cves"
    __table_args__ = (Index("ix_finding_cves_cve", "cve"),)

    finding_id: Mapped[str] = mapped_column(
        ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True
    )
    cve: Mapped[str] = mapped_column(String(40), primary_key=True)
    finding: Mapped[Finding] = relationship(back_populates="cve_links")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    __table_args__ = (Index("ix_audit_events_created_at", "created_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    action: Mapped[str] = mapped_column(String(120))
    object_type: Mapped[str] = mapped_column(String(80))
    object_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    detail: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    created_at: Mapped[str] = mapped_column(String(40))
    previous_hash: Mapped[str] = mapped_column(String(64), default="", server_default="")
    entry_hash: Mapped[str] = mapped_column(String(64), default="", server_default="")


class AuditChainHead(Base):
    __tablename__ = "audit_chain_heads"
    chain_name: Mapped[str] = mapped_column(String(80), primary_key=True)
    entry_hash: Mapped[str] = mapped_column(String(64), default="", server_default="")


class Session(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[str] = mapped_column(String(40), index=True)
    created_at: Mapped[str] = mapped_column(String(40))
    family_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    revoked_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class RefreshSession(Base):
    __tablename__ = "refresh_sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    family_id: Mapped[str] = mapped_column(String(64), index=True)
    expires_at: Mapped[str] = mapped_column(String(40), index=True)
    created_at: Mapped[str] = mapped_column(String(40))
    replaced_by_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    revoked_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class SyncRun(Base):
    __tablename__ = "sync_runs"
    __table_args__ = (
        Index(
            "uq_sync_runs_active_source",
            "source",
            unique=True,
            sqlite_where=text("status IN ('queued', 'running')"),
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    source: Mapped[str] = mapped_column(String(80), index=True)
    status: Mapped[str] = mapped_column(String(40))
    started_at: Mapped[str] = mapped_column(String(40))
    finished_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    records_read: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    records_written: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class CMDBSyncEvent(Base):
    """Durable event outbox for provider-confirmed CMDB synchronization."""

    __tablename__ = "cmdb_sync_events"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_cmdb_sync_event_idempotency"),
        CheckConstraint("direction IN ('outbound','inbound')", name="ck_cmdb_sync_event_direction"),
        CheckConstraint(
            "status IN ('queued','running','succeeded','awaiting_configuration',"
            "'retry_scheduled','failed','dead_letter','conflict')",
            name="ck_cmdb_sync_event_status",
        ),
        Index("ix_cmdb_sync_events_status_next", "status", "next_attempt_at"),
        Index("ix_cmdb_sync_events_asset_created", "asset_id", "created_at"),
        Index("ix_cmdb_sync_events_provider_created", "provider", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    direction: Mapped[str] = mapped_column(String(16), nullable=False)
    provider: Mapped[str] = mapped_column(String(80), nullable=False)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False)
    asset_id: Mapped[str | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    external_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    source_system: Mapped[str] = mapped_column(String(80), nullable=False)
    payload: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    max_attempts: Mapped[int] = mapped_column(Integer, default=8, server_default="8")
    last_attempt_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    next_attempt_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    provider_reference: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)
    completed_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class CMDBAssetLink(Base):
    """Correlation and last-synchronized snapshots for one provider asset record."""

    __tablename__ = "cmdb_asset_links"
    __table_args__ = (
        UniqueConstraint("provider", "external_id", name="uq_cmdb_asset_link_external"),
        Index("ix_cmdb_asset_links_provider", "provider"),
    )

    asset_id: Mapped[str] = mapped_column(
        ForeignKey("assets.id", ondelete="RESTRICT"), primary_key=True
    )
    provider: Mapped[str] = mapped_column(String(80), nullable=False)
    external_id: Mapped[str] = mapped_column(String(255), nullable=False)
    external_table: Mapped[str | None] = mapped_column(String(120), nullable=True)
    last_cmdb_snapshot: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    last_sam_snapshot: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    last_synced_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class CMDBReconciliation(Base):
    """Administrator-reviewed field conflicts; neither side is silently overwritten."""

    __tablename__ = "cmdb_reconciliations"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending','resolved','dismissed')",
            name="ck_cmdb_reconciliation_status",
        ),
        Index("ix_cmdb_reconciliation_status_created", "status", "created_at"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    event_id: Mapped[str] = mapped_column(
        ForeignKey("cmdb_sync_events.id", ondelete="RESTRICT"), unique=True, nullable=False
    )
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="RESTRICT"))
    conflicts: Mapped[str] = mapped_column(Text, nullable=False)
    sam_snapshot: Mapped[str] = mapped_column(Text, nullable=False)
    cmdb_snapshot: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="pending", server_default="pending")
    resolution: Mapped[str | None] = mapped_column(String(24), nullable=True)
    resolved_by: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    resolved_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)


class CMDBSandboxAsset(Base):
    """Isolated development adapter data; never represents a live CMDB provider."""

    __tablename__ = "cmdb_sandbox_assets"
    __table_args__ = (UniqueConstraint("external_id", name="uq_cmdb_sandbox_external"),)

    external_id: Mapped[str] = mapped_column(String(255), primary_key=True)
    payload: Mapped[str] = mapped_column(Text, nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)


class ExceptionRequest(Base):
    __tablename__ = "exception_requests"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[str | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reason: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[str] = mapped_column(String(40), index=True)
    status: Mapped[str] = mapped_column(
        String(40), default="Pending", server_default="Pending", index=True
    )
    reviewed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    review_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String(40))
    updated_at: Mapped[str] = mapped_column(String(40))


class ContainmentAction(Base):
    __tablename__ = "containment_actions"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    asset_id: Mapped[str] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), index=True)
    action: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(60), index=True)
    impact: Mapped[str] = mapped_column(Text)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[str] = mapped_column(String(40))
    updated_at: Mapped[str] = mapped_column(String(40))


class WorkflowRequest(Base):
    __tablename__ = "workflow_requests"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    kind: Mapped[str] = mapped_column(String(60), index=True)
    asset_id: Mapped[str | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    finding_id: Mapped[str | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    status: Mapped[str] = mapped_column(
        String(40), default="Pending", server_default="Pending", index=True
    )
    payload: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[str] = mapped_column(String(40))
    updated_at: Mapped[str] = mapped_column(String(40))


class ZeroDaySignal(Base):
    __tablename__ = "zero_day_signals"
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    title: Mapped[str] = mapped_column(String(500))
    severity: Mapped[str] = mapped_column(String(24))
    confidence: Mapped[str] = mapped_column(String(24))
    status: Mapped[str] = mapped_column(String(40), index=True)
    source: Mapped[str] = mapped_column(String(120))
    evidence: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    created_at: Mapped[str] = mapped_column(String(40))


class ThreatIntelRecord(Base):
    __tablename__ = "threat_intel_records"
    __table_args__ = (
        CheckConstraint(
            "epss_score IS NULL OR (epss_score >= 0 AND epss_score <= 1)",
            name="ck_threat_intel_epss_score",
        ),
        CheckConstraint(
            "epss_percentile IS NULL OR (epss_percentile >= 0 AND epss_percentile <= 1)",
            name="ck_threat_intel_epss_percentile",
        ),
        Index("ix_threat_intel_kev_epss", "kev_listed", "epss_score"),
    )

    cve: Mapped[str] = mapped_column(String(40), primary_key=True)
    kev_listed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    kev_catalog_version: Mapped[str | None] = mapped_column(String(80), nullable=True)
    kev_date_added: Mapped[str | None] = mapped_column(String(10), nullable=True)
    kev_due_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    kev_vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kev_product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kev_vulnerability_name: Mapped[str | None] = mapped_column(String(500), nullable=True)
    kev_short_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    kev_required_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    kev_ransomware_use: Mapped[str | None] = mapped_column(String(32), nullable=True)
    epss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_percentile: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_date: Mapped[str | None] = mapped_column(String(10), nullable=True)
    updated_at: Mapped[str] = mapped_column(String(40))


class ImportJob(Base):
    __tablename__ = "import_jobs"
    __table_args__ = (Index("uq_import_jobs_idempotency", "idempotency_hash", unique=True),)
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    source: Mapped[str] = mapped_column(String(80), index=True)
    status: Mapped[str] = mapped_column(String(40), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    job_type: Mapped[str] = mapped_column(String(24), default="import", server_default="import")
    input_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    column_mapping: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    task_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    idempotency_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    request_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    total_rows: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    processed_rows: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    rejected_rows: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    result_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[str] = mapped_column(String(40))
    updated_at: Mapped[str] = mapped_column(String(40))


class IdempotencyRecord(Base):
    __tablename__ = "idempotency_records"
    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    operation: Mapped[str] = mapped_column(String(120))
    response_status: Mapped[int] = mapped_column(Integer)
    response_body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(40), index=True)


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[str] = mapped_column(String(40), index=True)
    used_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    created_at: Mapped[str] = mapped_column(String(40))


class TicketLink(Base):
    __tablename__ = "ticket_links"
    __table_args__ = (
        UniqueConstraint("correlation_id", name="uq_ticket_links_correlation"),
        UniqueConstraint("idempotency_hash", name="uq_ticket_links_idempotency"),
        Index("ix_ticket_links_finding_created", "finding_ref", "created_at"),
        CheckConstraint(
            "status IN ('processing','created','failed','unknown')", name="ck_ticket_links_status"
        ),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    finding_id: Mapped[str | None] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    finding_ref: Mapped[str] = mapped_column(String(150))
    asset_ref: Mapped[str] = mapped_column(String(120))
    source: Mapped[str] = mapped_column(
        String(40), default="servicenow", server_default="servicenow"
    )
    correlation_id: Mapped[str] = mapped_column(String(40))
    idempotency_hash: Mapped[str] = mapped_column(String(64))
    request_hash: Mapped[str] = mapped_column(String(64))
    external_sys_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    external_number: Mapped[str | None] = mapped_column(String(80), nullable=True)
    status: Mapped[str] = mapped_column(
        String(24), default="processing", server_default="processing"
    )
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[str] = mapped_column(String(40))
    updated_at: Mapped[str] = mapped_column(String(40))


class ExternalDiscoveryTarget(Base):
    """Explicitly authorized DNS domains monitored through passive CT data."""

    __tablename__ = "external_discovery_targets"
    __table_args__ = (
        UniqueConstraint("domain", name="uq_external_discovery_targets_domain"),
        Index("ix_external_discovery_targets_active_domain", "active", "domain"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    domain: Mapped[str] = mapped_column(String(253), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    authorization_note: Mapped[str] = mapped_column(Text)
    authorized_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[str] = mapped_column(String(40))
    updated_at: Mapped[str] = mapped_column(String(40))
    last_run_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class ExternalDiscoveryRun(Base):
    """Durable status for a bounded pass through a passive certificate-transparency feed."""

    __tablename__ = "external_discovery_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued','running','completed','failed')",
            name="ck_external_discovery_runs_status",
        ),
        Index("ix_external_discovery_runs_target_started", "target_id", "started_at"),
        Index(
            "uq_external_discovery_runs_active_target",
            "target_id",
            unique=True,
            sqlite_where=text("status IN ('queued', 'running')"),
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    target_id: Mapped[str] = mapped_column(
        ForeignKey("external_discovery_targets.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[str] = mapped_column(String(24), index=True)
    started_at: Mapped[str] = mapped_column(String(40))
    finished_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    pages_read: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    records_read: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    candidates_created: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    candidates_updated: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class DiscoveredExternalAsset(Base):
    """Certificate-transparency hostname awaiting an operator decision."""

    __tablename__ = "discovered_external_assets"
    __table_args__ = (
        UniqueConstraint("target_id", "hostname", name="uq_discovered_external_target_hostname"),
        CheckConstraint(
            "status IN ('pending_review','accepted','dismissed')",
            name="ck_discovered_external_assets_status",
        ),
        Index("ix_discovered_external_status_last_seen", "status", "last_seen_at"),
    )

    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    target_id: Mapped[str] = mapped_column(
        ForeignKey("external_discovery_targets.id", ondelete="CASCADE"), index=True
    )
    hostname: Mapped[str] = mapped_column(String(253), nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), default="pending_review", server_default="pending_review"
    )
    first_seen_at: Mapped[str] = mapped_column(String(40))
    last_seen_at: Mapped[str] = mapped_column(String(40))
    evidence: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    last_run_id: Mapped[str | None] = mapped_column(
        ForeignKey("external_discovery_runs.id", ondelete="SET NULL"), nullable=True
    )
    asset_id: Mapped[str | None] = mapped_column(
        ForeignKey("assets.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    reviewed_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    review_note: Mapped[str | None] = mapped_column(Text, nullable=True)
