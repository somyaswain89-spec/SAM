from pydantic import BaseModel, ConfigDict, Field


class LifecycleTransition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(pattern=r"^(onboard|decommission)$")
    reason: str = Field(min_length=3, max_length=1000)


class LifecycleEventRead(BaseModel):
    id: str
    asset_id: str
    action: str
    previous_status: str
    new_status: str
    reason: str
    actor_id: int | None
    created_at: str
