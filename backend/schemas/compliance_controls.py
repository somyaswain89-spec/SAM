from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Framework = Literal[
    "NIST CSF 2.0", "NIST SP 800-53", "ISO/IEC 27001:2022", "CIS Controls v8", "SOC 2"
]
ControlStatus = Literal["not_assessed", "compliant", "partial", "non_compliant", "not_applicable"]


class ComplianceControlCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    framework: Framework
    control_id: str = Field(min_length=1, max_length=120)
    title: str = Field(min_length=3, max_length=500)
    owner: str = Field(default="", max_length=320)
    status: ControlStatus = "not_assessed"


class ComplianceControlUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(None, min_length=3, max_length=500)
    owner: str | None = Field(None, max_length=320)
    status: ControlStatus | None = None


class ComplianceEvidenceCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reference: str = Field(min_length=3, max_length=2000)
    description: str = Field(min_length=3, max_length=2000)
    expires_at: str | None = Field(None, max_length=40)

    @field_validator("expires_at")
    @classmethod
    def valid_timestamp(cls, value: str | None) -> str | None:
        if value is not None:
            from datetime import UTC, datetime

            timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                raise ValueError("expires_at must include a timezone")
            return timestamp.astimezone(UTC).isoformat()
        return value


class ComplianceAssetLinkCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=2, max_length=120)


class ComplianceFindingLinkCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(min_length=2, max_length=150)


class ComplianceEvidenceRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    reference: str
    description: str
    expires_at: str | None
    created_at: str


class ComplianceControlRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    framework: str
    control_id: str
    title: str
    owner: str
    status: str
    updated_at: str
    evidence: list[ComplianceEvidenceRead] = Field(default_factory=list)
    assets: list[dict[str, str]] = Field(default_factory=list)
    findings: list[dict[str, str]] = Field(default_factory=list)


class ComplianceControlPage(BaseModel):
    items: list[ComplianceControlRead]
    total: int
    limit: int
    offset: int
