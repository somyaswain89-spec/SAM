"""Public response contracts for lifecycle notification operations."""

from pydantic import BaseModel, Field


class NotificationAttemptRead(BaseModel):
    id: str
    attempt_number: int
    status: str
    attempted_at: str
    completed_at: str | None
    error: str | None
    provider_reference: str | None


class LifecycleNotificationRead(BaseModel):
    id: str
    event_id: str
    asset_id: str
    asset_name: str
    asset_kind: str
    asset_owner: str
    business_service: str | None
    event_action: str
    actor_id: int | None
    actor_email: str | None
    previous_status: str
    new_status: str
    reason: str
    idempotency_key: str
    source_system: str
    correlation_id: str | None
    recipient: str | None
    status: str
    attempt_count: int
    last_attempt_at: str | None
    next_retry_at: str | None
    last_error: str | None
    provider_reference: str | None
    cmdb_sync_event_id: str | None
    cmdb_provider: str | None
    cmdb_sync_status: str | None
    cmdb_external_reference: str | None
    cmdb_last_error: str | None
    sent_at: str | None
    acknowledged_by: int | None
    acknowledged_at: str | None
    created_at: str
    attempts: list[NotificationAttemptRead] = Field(default_factory=list)


class LifecycleNotificationPage(BaseModel):
    items: list[LifecycleNotificationRead]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)


class NotificationAcknowledged(BaseModel):
    id: str
    acknowledged_by: int
    acknowledged_at: str
    status: str


class NotificationRetryQueued(BaseModel):
    id: str
    status: str
    queued_at: str
