from __future__ import annotations

import argparse
import json
from pathlib import Path

from .engine import LoginRiskEngine
from .models import LoginEvent


PROJECT_ROOT = Path(__file__).resolve().parents[2]


def load_events(path: Path) -> list[LoginEvent]:
    with path.open("r", encoding="utf-8") as file:
        payload = json.load(file)
    return [LoginEvent.model_validate(item) for item in payload]


def save_results(path: Path, results: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as file:
        json.dump(results, file, indent=2, default=str)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Detect suspicious login events."
    )
    parser.add_argument(
        "--history",
        type=Path,
        default=PROJECT_ROOT / "data" / "historical_logins.json",
    )
    parser.add_argument(
        "--events",
        type=Path,
        default=PROJECT_ROOT / "data" / "new_logins.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "output" / "alerts.json",
    )
    parser.add_argument(
        "--include-low-risk",
        action="store_true",
        help="Include low-risk results in the output.",
    )
    return parser


def main() -> None:
    args = build_parser().parse_args()

    historical_events = load_events(args.history)
    new_events = load_events(args.events)

    engine = LoginRiskEngine(historical_events)
    results = engine.process_events(
        new_events,
        include_low_risk=args.include_low_risk,
    )

    serialized = [
        result.model_dump(mode="json")
        for result in results
    ]

    save_results(args.output, serialized)
    print(json.dumps(serialized, indent=2))


if __name__ == "__main__":
    main()
