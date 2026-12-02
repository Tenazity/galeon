from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, Field, model_validator


class DispositionUpdate(BaseModel):
    status: Literal["open", "accepted", "resolved", "false_positive"]
    rationale: str = Field(min_length=1, max_length=1000)
    expires_at: datetime | None = None

    @model_validator(mode="after")
    def validate_disposition_expiry(self):
        if self.status in ("accepted", "false_positive"):
            if self.expires_at is None:
                raise ValueError("Accepted-risk and false-positive dispositions require an expiry.")
            if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
                raise ValueError("Disposition expiry must include a timezone.")
            now = datetime.now(timezone.utc)
            expiry = self.expires_at.astimezone(timezone.utc)
            if expiry <= now or expiry > now + timedelta(days=365):
                raise ValueError("Disposition expiry must be within the next 365 days.")
        elif self.expires_at is not None:
            raise ValueError("Expiry is only valid for accepted-risk or false-positive dispositions.")
        return self
