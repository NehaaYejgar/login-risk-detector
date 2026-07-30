from __future__ import annotations

from .models import LoginEvent, RuleEvidence, UserProfile


COUNTRY_NAMES = {
    "US": "United States",
    "DE": "Germany",
    "IN": "India",
    "GB": "United Kingdom",
    "CA": "Canada",
    "AU": "Australia",
}


def _country_name(code: str | None) -> str:
    if not code:
        return "an unknown country"
    return COUNTRY_NAMES.get(code, code)


def _location(event: LoginEvent) -> str:
    if event.city and event.country:
        return f"{event.city}, {_country_name(event.country)}"
    if event.country:
        return _country_name(event.country)
    return "an unfamiliar location"


def _local_time(event: LoginEvent) -> str:
    offset = event.timezone_offset_hours or 0
    local_timestamp = event.timestamp.replace(tzinfo=event.timestamp.tzinfo)
    local_timestamp = local_timestamp.astimezone(event.timestamp.tzinfo)
    local_hour = (local_timestamp.hour + int(offset)) % 24
    minute = event.timestamp.minute
    suffix = "AM" if local_hour < 12 else "PM"
    display_hour = local_hour % 12 or 12
    return f"{display_hour}:{minute:02d} {suffix} local time"


def generate_user_explanation(
    event: LoginEvent,
    evidence: RuleEvidence,
    verdict: str,
) -> str:
    opening = f"We noticed a sign-in from {_location(event)} at {_local_time(event)}."
    details: list[str] = []

    if evidence.new_device:
        details.append("It came from a device we have not seen before.")

    if "impossible_travel" in evidence.rules_fired and evidence.previous_event:
        previous = evidence.previous_event
        details.append(
            f"Your previous sign-in was from {_location(previous)} only "
            f"{evidence.hours_between:.1f} hours earlier, which is faster than "
            "normal travel would allow."
        )

    if "failed_login_burst" in evidence.rules_fired:
        details.append(
            f"We also saw {evidence.failed_login_count_30m} failed sign-in attempts "
            "within the previous 30 minutes."
        )

    if evidence.unusual_auth_method:
        details.append("The sign-in used a method you do not normally use.")

    if evidence.unusual_hour and not details:
        details.append("The sign-in happened at a time you do not normally use this account.")

    if verdict == "high_risk":
        action = (
            "If this was not you, reset your password, sign out other sessions, "
            "and review your recent sign-ins immediately."
        )
    elif verdict == "medium_risk":
        action = (
            "Please review this sign-in and secure your account if you do not recognize it."
        )
    else:
        action = "No action is required if you recognize this sign-in."

    return " ".join([opening, *details, action])


def generate_admin_explanation(
    event: LoginEvent,
    profile: UserProfile | None,
    evidence: RuleEvidence,
    score: float,
) -> str:
    rules = ", ".join(evidence.rules_fired) or "none"
    details = [f"Score {score:.2f}. Rules: {rules}."]

    if "impossible_travel" in evidence.rules_fired and evidence.previous_event:
        previous = evidence.previous_event
        details.append(
            f"Impossible travel: {previous.city or 'unknown'}, "
            f"{previous.country or 'unknown'} -> {event.city or 'unknown'}, "
            f"{event.country or 'unknown'} in {evidence.hours_between:.2f}h, "
            f"{evidence.distance_km:.2f}km, implied speed "
            f"{evidence.implied_speed_kmh:.2f}km/h."
        )

    if evidence.new_device:
        details.append(
            f"New device fingerprint: {evidence.current_device_fingerprint}."
        )

    if evidence.new_country:
        details.append(f"New country: {event.country}.")

    if evidence.unusual_hour:
        details.append(
            f"Unusual local login hour: {evidence.local_login_hour}:00."
        )

    if evidence.unusual_auth_method:
        details.append(f"New authentication method: {event.auth_method}.")

    if evidence.failed_login_count_30m:
        details.append(
            f"Failed attempts in prior 30 minutes: "
            f"{evidence.failed_login_count_30m}."
        )

    if profile:
        details.append(
            f"Prior profile: {profile.successful_logins} successful logins, "
            f"countries={sorted(profile.countries)}, "
            f"{len(profile.devices)} known device(s), "
            f"auth_methods={sorted(profile.auth_methods)}."
        )
    else:
        details.append("No prior user profile was available.")

    return " ".join(details)
