from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Literal

from pydantic import BaseModel, Field, model_validator


class ScopeCreate(BaseModel):
    domain: str
    authorization_confirmed: bool
    authorization_reference: str = Field(min_length=1, max_length=255)
    passive_lookup_approved: bool = False
    sslmate_lookup_approved: bool = False
    commoncrawl_lookup_approved: bool = False
    active_checks_enabled: bool = False
    expires_in_days: int = Field(default=90, ge=1, le=365)
    active_window_start: datetime | None = None
    active_window_end: datetime | None = None
    excluded_domains: list[str] = Field(default_factory=list, max_length=100)

    @model_validator(mode="after")
    def validate_rules_of_engagement(self):
        if self.active_checks_enabled:
            if self.active_window_start is None or self.active_window_end is None:
                raise ValueError(
                    "Active checks require an explicit start and end time for the approved window."
                )
            for value in (self.active_window_start, self.active_window_end):
                if value.tzinfo is None or value.utcoffset() is None:
                    raise ValueError("Active check windows must include a timezone.")
            if self.active_window_end <= self.active_window_start:
                raise ValueError("Active check window end must be after its start.")
            now = datetime.now(timezone.utc)
            if self.active_window_end.astimezone(timezone.utc) <= now:
                raise ValueError("Active check window must not have ended.")
            if self.active_window_end - self.active_window_start > timedelta(days=7):
                raise ValueError("Active check windows may not exceed seven days.")
            authorization_end = now + timedelta(days=self.expires_in_days)
            if self.active_window_end.astimezone(timezone.utc) > authorization_end:
                raise ValueError("Active check window must end before authorization expires.")
        return self

    @model_validator(mode="before")
    @classmethod
    def normalize_authorization_reference(cls, values):
        if isinstance(values, dict) and isinstance(values.get("authorization_reference"), str):
            reference = values["authorization_reference"].strip()
            if not reference:
                raise ValueError("Authorization reference must not be blank.")
            values["authorization_reference"] = reference
        return values


class ScopeView(BaseModel):
    id: str
    domain: str
    state: Literal["pending", "verified", "expired", "revoked"]
    dns_challenge_name: str
    dns_challenge_value: str
    authorization_reference: str
    expires_at: str
    passive_lookup_approved: bool
    sslmate_lookup_approved: bool
    commoncrawl_lookup_approved: bool
    active_checks_enabled: bool
    active_window_start: str | None
    active_window_end: str | None
    excluded_domains: list[str]
    verified_at: str | None
