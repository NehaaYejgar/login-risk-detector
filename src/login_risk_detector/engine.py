from __future__ import annotations

from datetime import timedelta
from typing import Iterable

from .explanations import generate_admin_explanation, generate_user_explanation
from .models import LoginEvent, RiskResult, UserProfile
from .profiling import build_user_profiles, device_fingerprint, local_hour
from .rules import evaluate_rules
from .scoring import calculate_score, determine_verdict


class LoginRiskEngine:
    def __init__(
        self,
        historical_events: Iterable[LoginEvent] | None = None,
        window_days: int = 90,
    ) -> None:
        self.window_days = window_days
        self.history: list[LoginEvent] = sorted(
            list(historical_events or []),
            key=lambda event: event.timestamp,
        )
        self.profiles: dict[str, UserProfile] = build_user_profiles(
            self.history,
            window_days=self.window_days,
        )

    def rebuild_profiles(self) -> None:
        self.profiles = build_user_profiles(
            self.history,
            window_days=self.window_days,
        )

    def score_event(self, event: LoginEvent, update_profile: bool = True) -> RiskResult:
        profile = self.profiles.get(event.user_id)
        evidence = evaluate_rules(event, profile)
        score = calculate_score(evidence.rules_fired)
        verdict = determine_verdict(score)

        result = RiskResult(
            event_id=event.event_id,
            user_id=event.user_id,
            score=score,
            verdict=verdict,
            rules_fired=evidence.rules_fired,
            explanation_user=generate_user_explanation(event, evidence, verdict),
            explanation_admin=generate_admin_explanation(
                event,
                profile,
                evidence,
                score,
            ),
            evidence=evidence,
        )

        if update_profile:
            self.history.append(event)
            self.history.sort(key=lambda item: item.timestamp)
            self.rebuild_profiles()

        return result

    def process_events(
        self,
        events: Iterable[LoginEvent],
        include_low_risk: bool = False,
    ) -> list[RiskResult]:
        results: list[RiskResult] = []

        for event in sorted(events, key=lambda item: item.timestamp):
            result = self.score_event(event, update_profile=True)
            if include_low_risk or result.verdict != "low_risk":
                results.append(result)

        return results
