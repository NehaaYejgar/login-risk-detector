from src.login_risk_detector.engine import LoginRiskEngine
from src.login_risk_detector.models import LoginEvent


def event(
    event_id: str,
    timestamp: str,
    city: str,
    country: str,
    latitude: float,
    longitude: float,
    user_agent: str,
    auth_method: str,
) -> LoginEvent:
    return LoginEvent(
        event_id=event_id,
        user_id="u_4823",
        timestamp=timestamp,
        ip_address="198.51.100.10",
        user_agent=user_agent,
        country=country,
        city=city,
        latitude=latitude,
        longitude=longitude,
        timezone_offset_hours=0,
        auth_method=auth_method,
        success=True,
    )


def test_engine_generates_two_explanations_from_same_evidence() -> None:
    history = [
        event(
            "evt_101",
            "2026-07-27T12:00:00Z",
            "Boston",
            "US",
            42.3601,
            -71.0589,
            "Chrome on Windows",
            "password_mfa",
        ),
        event(
            "evt_102",
            "2026-07-27T13:00:00Z",
            "Boston",
            "US",
            42.3601,
            -71.0589,
            "Chrome on Windows",
            "password_mfa",
        ),
    ]

    engine = LoginRiskEngine(history)

    result = engine.score_event(
        event(
            "evt_001",
            "2026-07-27T15:00:00Z",
            "Berlin",
            "DE",
            52.52,
            13.405,
            "Firefox on Linux",
            "password",
        ),
        update_profile=False,
    )

    assert result.verdict == "high_risk"
    assert "Berlin" in result.explanation_user
    assert "Impossible travel" in result.explanation_admin
    assert result.rules_fired == result.evidence.rules_fired
