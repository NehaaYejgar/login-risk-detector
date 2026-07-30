from __future__ import annotations

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class LoginEvent(BaseModel):
    model_config = ConfigDict(extra="ignore")

    event_id: str
    user_id: str
    timestamp: datetime
    ip_address: str
    user_agent: str

    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    timezone_offset_hours: Optional[float] = None
    asn: Optional[str] = None
    auth_method: Optional[str] = None
    success: bool = True

    @field_validator("timestamp")
    @classmethod
    def ensure_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamp must include timezone information")
        return value

    @property
    def has_geo_coordinates(self) -> bool:
        return self.latitude is not None and self.longitude is not None


class UserProfile(BaseModel):
    user_id: str
    window_days: int = 90
    total_events: int = 0
    successful_logins: int = 0
    failed_logins: int = 0
    countries: dict[str, int] = Field(default_factory=dict)
    local_hours: dict[int, int] = Field(default_factory=dict)
    devices: dict[str, int] = Field(default_factory=dict)
    auth_methods: dict[str, int] = Field(default_factory=dict)
    asns: dict[str, int] = Field(default_factory=dict)
    recent_failed_timestamps: list[datetime] = Field(default_factory=list)
    last_successful_login: Optional[LoginEvent] = None


class RuleEvidence(BaseModel):
    rules_fired: list[str] = Field(default_factory=list)
    new_device: bool = False
    new_country: bool = False
    unusual_hour: bool = False
    unusual_auth_method: bool = False
    failed_login_count_30m: int = 0

    current_device_fingerprint: Optional[str] = None
    local_login_hour: Optional[int] = None

    previous_event: Optional[LoginEvent] = None
    distance_km: Optional[float] = None
    hours_between: Optional[float] = None
    implied_speed_kmh: Optional[float] = None


class RiskResult(BaseModel):
    event_id: str
    user_id: str
    score: float
    verdict: str
    rules_fired: list[str]
    explanation_user: str
    explanation_admin: str
    evidence: RuleEvidence
