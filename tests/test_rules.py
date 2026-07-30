from datetime import datetime, timezone

from src.login_risk_detector.models import LoginEvent
from src.login_risk_detector.profiling import build_user_profiles
from src.login_risk_detector.rules import evaluate_rules, haversine_distance_km
from src.login_risk_detector.scoring import calculate_score, determine_verdict


def make_event(
    event_id: str,
    timestamp: str,
    city: str,
    country: str,
    latitude: float,
    longitude: float,
    user_agent: str = "Chrome on Windows",
    auth_method: str = "password_mfa",
) -> LoginEvent:
    return LoginEvent(
        event_id=event_id,
        user_id="u_test",
        timestamp=timestamp,
        ip_address="203.0.113.10",
        user_agent=user_agent,
        country=country,
        city=city,
        latitude=latitude,
        longitude=longitude,
        timezone_offset_hours=0,
        auth_method=auth_method,
        success=True,
    )


def test_boston_to_berlin_distance() -> None:
    distance = haversine_distance_km(
        42.3601,
        -71.0589,
        52.52,
        13.405,
    )
    assert 6000 < distance < 6200


def test_impossible_travel_and_new_device_country() -> None:
    history = [
        make_event(
            "evt_1",
            "2026-07-27T12:00:00Z",
            "Boston",
            "US",
            42.3601,
            -71.0589,
        ),
        make_event(
            "evt_2",
            "2026-07-27T13:00:00Z",
            "Boston",
            "US",
            42.3601,
            -71.0589,
        ),
    ]

    profile = build_user_profiles(history)["u_test"]

    suspicious = make_event(
        "evt_3",
        "2026-07-27T15:00:00Z",
        "Berlin",
        "DE",
        52.52,
        13.405,
        user_agent="Firefox on Linux",
        auth_method="password",
    )

    evidence = evaluate_rules(suspicious, profile)

    assert "impossible_travel" in evidence.rules_fired
    assert "new_device_new_country" in evidence.rules_fired
    assert evidence.implied_speed_kmh is not None
    assert evidence.implied_speed_kmh > 1000


def test_scoring_thresholds() -> None:
    score = calculate_score(
        ["impossible_travel", "new_device_new_country"]
    )
    assert score == 0.80
    assert determine_verdict(score) == "high_risk"
    assert determine_verdict(0.50) == "medium_risk"
    assert determine_verdict(0.20) == "low_risk"
