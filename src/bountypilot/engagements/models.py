"""Domain models for engagements and scope rules."""

import uuid
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from bountypilot.core.enums import AssessmentStatus
from bountypilot.core.models import AuthorizationRecord, TargetDefinition


def utc_now() -> datetime:
    """Return current UTC timestamp."""
    return datetime.now(UTC)


class Engagement(BaseModel):
    """Assessment engagement record with scope rules and authorization assertion."""

    engagement_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    description: str = ""
    target_definition: TargetDefinition
    authorization: AuthorizationRecord | None = None
    created_at: datetime = Field(default_factory=utc_now)
    status: AssessmentStatus = AssessmentStatus.PENDING
    owner_id: str = Field(
        default="default_analyst",
        description="Tenant or user identifier owning this engagement.",
    )

    @property
    def is_authorized(self) -> bool:
        """Return True if an explicit analyst authorization assertion is on record."""
        return self.authorization is not None
