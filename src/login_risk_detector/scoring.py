from __future__ import annotations


RULE_WEIGHTS: dict[str, float] = {
    "impossible_travel": 0.55,
    "new_device_new_country": 0.25,
    "unusual_login_hour": 0.10,
    "unusual_auth_method": 0.10,
    "failed_login_burst": 0.20,
    "insufficient_history": 0.05,
}


def calculate_score(rules_fired: list[str]) -> float:
    score = sum(RULE_WEIGHTS.get(rule, 0.0) for rule in set(rules_fired))
    return round(min(score, 1.0), 2)


def determine_verdict(score: float) -> str:
    if score >= 0.75:
        return "high_risk"
    if score >= 0.40:
        return "medium_risk"
    return "low_risk"
