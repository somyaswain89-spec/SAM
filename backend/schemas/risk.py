"""Request and response contracts for configurable risk scoring policies."""

from pydantic import BaseModel, Field, model_validator

SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")


class RiskScoringPolicyInput(BaseModel):
    severity_weights: dict[str, int]
    external_exposure_points: int = Field(ge=0, le=100)
    critical_asset_points: int = Field(ge=0, le=100)
    kev_points: int = Field(ge=0, le=100)
    epss_max_points: int = Field(ge=0, le=100)
    age_week_points: int = Field(ge=0, le=100)
    age_max_points: int = Field(ge=0, le=100)
    priority_p1_threshold: int = Field(ge=1, le=100)
    priority_p2_threshold: int = Field(ge=1, le=100)
    priority_p3_threshold: int = Field(ge=1, le=100)
    change_reason: str = Field(min_length=5, max_length=500)

    @model_validator(mode="after")
    def validate_policy(self):
        if set(self.severity_weights) != set(SEVERITIES):
            raise ValueError("severity_weights must contain each supported severity exactly once")
        if any(not 0 <= weight <= 100 for weight in self.severity_weights.values()):
            raise ValueError("severity weights must be between 0 and 100")
        if not (
            self.priority_p1_threshold > self.priority_p2_threshold > self.priority_p3_threshold
        ):
            raise ValueError("priority thresholds must be strictly descending")
        return self


class RiskScoringPolicyRead(BaseModel):
    model_name: str
    version: int
    severity_weights: dict[str, int]
    external_exposure_points: int
    critical_asset_points: int
    kev_points: int
    epss_max_points: int
    age_week_points: int
    age_max_points: int
    priority_p1_threshold: int
    priority_p2_threshold: int
    priority_p3_threshold: int
    active: bool
    change_reason: str
    created_at: str


class SlaPolicyInput(BaseModel):
    remediation_days: int = Field(ge=1, le=3650)
    warning_days: int = Field(default=7, ge=0, le=3650)
    escalation_days: list[int] = Field(default_factory=list, max_length=8)
    change_reason: str = Field(
        default="Updated through SAM risk policy editor", min_length=5, max_length=500
    )

    @model_validator(mode="after")
    def validate_escalation_days(self):
        if any(day < 1 or day > 3650 for day in self.escalation_days):
            raise ValueError("escalation days must be between 1 and 3650")
        if self.escalation_days != sorted(set(self.escalation_days)):
            raise ValueError("escalation days must be unique and ascending")
        return self
