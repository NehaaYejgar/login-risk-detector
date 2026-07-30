from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .engine import LoginRiskEngine
from .models import LoginEvent, RiskResult


app = FastAPI(
    title="Login Risk Detector",
    version="1.0.0",
    description=(
        "Scores login events against a rolling user profile and returns "
        "user-facing and admin-facing explanations."
    ),
)

engine = LoginRiskEngine()


class EventBatch(BaseModel):
    events: list[LoginEvent] = Field(default_factory=list)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/profiles/load")
def load_profiles(batch: EventBatch) -> dict[str, int]:
    global engine
    engine = LoginRiskEngine(batch.events)
    return {
        "events_loaded": len(batch.events),
        "profiles_created": len(engine.profiles),
    }


@app.post("/score", response_model=RiskResult)
def score_login(event: LoginEvent) -> RiskResult:
    return engine.score_event(event, update_profile=True)
