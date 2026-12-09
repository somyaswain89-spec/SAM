"""Validated public contracts for CMDB event history and inbound change feeds."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class CMDBWebhookEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    event_type: Literal[
        "asset.created",
        "asset.updated",
        "asset.decommissioned",
        "asset.reactivated",
        "asset.deleted",
    ]
    external_id: str = Field(min_length=1, max_length=255)
    table: str | None = Field(default=None, max_length=120)
    occurred_at: str | None = Field(default=None, max_length=40)
    data: dict[str, Any] = Field(max_length=100)


class CMDBSyncEventRead(BaseModel):
    id: str
    direction: Literal["inbound", "outbound"]
    provider: str
    event_type: str
    asset_id: str | None
    external_id: str | None
    correlation_id: str
    source_system: str
    status: str
    attempt_count: int
    max_attempts: int
    last_attempt_at: str | None
    next_attempt_at: str | None
    provider_reference: str | None
    last_error: str | None
    created_at: str
    updated_at: str
    completed_at: str | None


class CMDBReconciliationRead(BaseModel):
    id: str
    event_id: str
    asset_id: str
    conflicts: dict[str, dict[str, Any]]
    status: Literal["pending", "resolved", "dismissed"]
    resolution: str | None
    resolved_by: int | None
    resolved_at: str | None
    created_at: str


class CMDBReconciliationResolve(BaseModel):
    resolution: Literal["use_sam", "use_cmdb"]
    note: str = Field(min_length=3, max_length=1000)


class CMDBStatusRead(BaseModel):
    provider: str
    mode: Literal["live", "sandbox", "unconfigured"]
    inbound_enabled: bool
    outbound_enabled: bool
    counts: dict[str, int]
    last_success_at: str | None
    note: str
