from __future__ import annotations

from datetime import timedelta
from math import asin, cos, radians, sin, sqrt

from .models import LoginEvent, RuleEvidence, UserProfile
from .profiling import device_fingerprint, local_hour, typical_hours


IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM = 500.0
IMPOSSIBLE_TRAVEL_SPEED_KMH = 1000.0
FAILED_LOGIN_WINDOW_MINUTES = 30
FAILED_LOGIN_THRESHOLD = 3
MIN_PROFILE_SUCCESSES = 2


def haversine_distance_km(
    latitude_1: float,
    longitude_1: float,
    latitude_2: float,
    longitude_2: float,
) -> float:
    earth_radius_km = 6371.0088

    lat_1 = radians(latitude_1)
    lat_2 = radians(latitude_2)
    delta_lat = radians(latitude_2 - latitude_1)
    delta_lon = radians(longitude_2 - longitude_1)

    calculation = (
        sin(delta_lat / 2) ** 2
        + cos(lat_1) * cos(lat_2) * sin(delta_lon / 2) ** 2
    )

    return 2 * earth_radius_km * asin(sqrt(calculation))


def evaluate_rules(
    event: LoginEvent,
    profile: UserProfile | None,
) -> RuleEvidence:
    evidence = RuleEvidence(
        current_device_fingerprint=device_fingerprint(event.user_agent),
        local_login_hour=local_hour(event),
    )

    if profile is None or profile.successful_logins < MIN_PROFILE_SUCCESSES:
        evidence.rules_fired.append("insufficient_history")
        return evidence

    evidence.new_device = evidence.current_device_fingerprint not in profile.devices
    evidence.new_country = bool(
        event.country and event.country not in profile.countries
    )

    known_hours = typical_hours(profile)
    evidence.unusual_hour = bool(
        known_hours and evidence.local_login_hour not in known_hours
    )

    evidence.unusual_auth_method = bool(
        event.auth_method
        and profile.auth_methods
        and event.auth_method not in profile.auth_methods
    )

    recent_failed_cutoff = event.timestamp - timedelta(
        minutes=FAILED_LOGIN_WINDOW_MINUTES
    )
    evidence.failed_login_count_30m = sum(
        recent_failed_cutoff <= timestamp <= event.timestamp
        for timestamp in profile.recent_failed_timestamps
    )

    if evidence.new_device and evidence.new_country:
        evidence.rules_fired.append("new_device_new_country")

    if evidence.unusual_hour:
        evidence.rules_fired.append("unusual_login_hour")

    if evidence.unusual_auth_method:
        evidence.rules_fired.append("unusual_auth_method")

    if evidence.failed_login_count_30m >= FAILED_LOGIN_THRESHOLD:
        evidence.rules_fired.append("failed_login_burst")

    previous = profile.last_successful_login
    if previous and previous.has_geo_coordinates and event.has_geo_coordinates:
        elapsed_hours = (
            event.timestamp - previous.timestamp
        ).total_seconds() / 3600

        if elapsed_hours > 0:
            distance = haversine_distance_km(
                previous.latitude,
                previous.longitude,
                event.latitude,
                event.longitude,
            )
            implied_speed = distance / elapsed_hours

            evidence.previous_event = previous
            evidence.distance_km = round(distance, 2)
            evidence.hours_between = round(elapsed_hours, 2)
            evidence.implied_speed_kmh = round(implied_speed, 2)

            if (
                distance >= IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM
                and implied_speed >= IMPOSSIBLE_TRAVEL_SPEED_KMH
            ):
                evidence.rules_fired.append("impossible_travel")

    return evidence
