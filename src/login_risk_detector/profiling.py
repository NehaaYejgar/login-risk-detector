from __future__ import annotations

import hashlib
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Iterable

from .models import LoginEvent, UserProfile


def device_fingerprint(user_agent: str) -> str:
    normalized = " ".join(user_agent.lower().strip().split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]


def local_hour(event: LoginEvent) -> int:
    offset = event.timezone_offset_hours or 0
    adjusted = event.timestamp.astimezone(timezone.utc) + timedelta(hours=offset)
    return adjusted.hour


def build_user_profiles(
    events: Iterable[LoginEvent],
    window_days: int = 90,
    as_of: datetime | None = None,
) -> dict[str, UserProfile]:
    events = list(events)
    if not events:
        return {}

    reference_time = as_of or max(event.timestamp for event in events)
    cutoff = reference_time - timedelta(days=window_days)

    profiles: dict[str, UserProfile] = {}

    for event in sorted(events, key=lambda item: item.timestamp):
        if event.timestamp < cutoff:
            continue

        profile = profiles.setdefault(
            event.user_id,
            UserProfile(user_id=event.user_id, window_days=window_days),
        )

        profile.total_events += 1

        if not event.success:
            profile.failed_logins += 1
            profile.recent_failed_timestamps.append(event.timestamp)
            continue

        profile.successful_logins += 1

        fingerprint = device_fingerprint(event.user_agent)
        profile.devices[fingerprint] = profile.devices.get(fingerprint, 0) + 1

        if event.country:
            profile.countries[event.country] = profile.countries.get(event.country, 0) + 1

        profile.local_hours[local_hour(event)] = (
            profile.local_hours.get(local_hour(event), 0) + 1
        )

        if event.auth_method:
            profile.auth_methods[event.auth_method] = (
                profile.auth_methods.get(event.auth_method, 0) + 1
            )

        if event.asn:
            profile.asns[event.asn] = profile.asns.get(event.asn, 0) + 1

        profile.last_successful_login = event

    return profiles


def typical_hours(profile: UserProfile, minimum_share: float = 0.15) -> set[int]:
    total = sum(profile.local_hours.values())
    if total == 0:
        return set()

    return {
        hour
        for hour, count in profile.local_hours.items()
        if count / total >= minimum_share
    }
