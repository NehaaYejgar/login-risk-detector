# Login Risk Detector

A rule-based cybersecurity project that watches login events, builds a rolling behavioral profile for each user, detects suspicious sessions, assigns a risk score, and generates two explanations from the same evidence:

- A plain-language explanation for the user
- A technical explanation for the security team

## Features

- Rolling 90-day user profile
- Impossible-travel detection
- New-device and new-country detection
- Unusual login-hour detection
- Authentication-method anomaly detection
- Failed-login burst detection
- Deterministic risk scoring
- User-facing and admin-facing explanations
- Batch command-line processing
- FastAPI endpoint for scoring individual login events
- Unit tests

## Project structure

```text
login-risk-detector/
├── data/
│   ├── historical_logins.json
│   └── new_logins.json
├── output/
│   └── .gitkeep
├── src/
│   └── login_risk_detector/
│       ├── __init__.py
│       ├── api.py
│       ├── cli.py
│       ├── engine.py
│       ├── explanations.py
│       ├── models.py
│       ├── profiling.py
│       ├── rules.py
│       └── scoring.py
├── tests/
│   ├── test_engine.py
│   └── test_rules.py
├── .gitignore
├── requirements.txt
└── README.md
```

## Input format

Every login event must contain:

```json
{
  "event_id": "evt_001",
  "user_id": "u_4823",
  "timestamp": "2026-07-27T15:45:00Z",
  "ip_address": "85.214.10.20",
  "user_agent": "Firefox 128 on Linux"
}
```

The following fields are optional:

```json
{
  "country": "DE",
  "city": "Berlin",
  "latitude": 52.52,
  "longitude": 13.405,
  "timezone_offset_hours": 2,
  "asn": "AS24940",
  "auth_method": "password",
  "success": true
}
```

For the demo, geographic information is already included in the data. A production system would resolve IP addresses with a trusted GeoIP provider.

## Risk rules

| Rule | Weight | Meaning |
|---|---:|---|
| `impossible_travel` | 0.55 | The distance and elapsed time imply travel faster than 1,000 km/h |
| `new_device_new_country` | 0.25 | Both the device and country are new for the user |
| `unusual_login_hour` | 0.10 | The login hour falls outside the user's typical hours |
| `unusual_auth_method` | 0.10 | The authentication method has not been used before |
| `failed_login_burst` | 0.20 | Three or more recent failed attempts were observed |
| `insufficient_history` | 0.05 | Not enough prior activity exists to form a reliable profile |

Scores are capped at 1.00.

## Verdicts

| Score | Verdict |
|---:|---|
| 0.00–0.39 | `low_risk` |
| 0.40–0.74 | `medium_risk` |
| 0.75–1.00 | `high_risk` |

## Setup

Create and activate a virtual environment:

```bash
python -m venv .venv
```

Windows:

```bash
.venv\Scripts\activate
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the batch processor

From the project root:

```bash
python -m src.login_risk_detector.cli
```

The generated alerts are saved to:

```text
output/alerts.json
```

You can also specify custom files:

```bash
python -m src.login_risk_detector.cli \
  --history data/historical_logins.json \
  --events data/new_logins.json \
  --output output/alerts.json
```

## Run the API

```bash
uvicorn src.login_risk_detector.api:app --reload
```

Open the interactive API documentation at:

```text
http://127.0.0.1:8000/docs
```

### API endpoints

- `GET /health`
- `POST /profiles/load`
- `POST /score`

Load historical events first:

```json
{
  "events": [
    {
      "event_id": "evt_101",
      "user_id": "u_4823",
      "timestamp": "2026-07-25T14:00:00Z",
      "ip_address": "34.201.10.10",
      "user_agent": "Chrome 126 on Windows 11",
      "country": "US",
      "city": "Boston",
      "latitude": 42.3601,
      "longitude": -71.0589,
      "timezone_offset_hours": -4,
      "auth_method": "password_mfa",
      "success": true
    }
  ]
}
```

Then score a new event with `POST /score`.

## Run tests

```bash
pytest
```

## Example alert

```json
{
  "event_id": "evt_001",
  "user_id": "u_4823",
  "score": 1.0,
  "verdict": "high_risk",
  "rules_fired": [
    "new_device_new_country",
    "unusual_login_hour",
    "impossible_travel"
  ],
  "explanation_user": "We noticed a sign-in from Berlin, Germany at 5:45 PM local time. It came from a device we have not seen before. Your previous sign-in was from Boston, United States only 2.0 hours earlier, which is faster than normal travel would allow. The sign-in used a method you do not normally use. If this was not you, reset your password, sign out other sessions, and review your recent sign-ins immediately.",
  "explanation_admin": "Score 1.00. Rules: new_device_new_country, unusual_login_hour, unusual_auth_method, impossible_travel. Impossible travel: Boston, US -> Berlin, DE in 2.00h, 6080.70km, implied speed 3040.35km/h. New device fingerprint: ce3edc3be753. New country: DE. Unusual local login hour: 17:00. New authentication method: password."
}
```

## Assumptions and limitations

- The demo uses rule-based scoring rather than machine learning.
- The user-agent string is hashed as a simplified device fingerprint.
- Geographic fields are supplied directly in the demo dataset.
- VPNs, proxies, mobile networks, shared accounts, and corporate gateways can create false positives.
- A real system should use secure storage, trusted GeoIP and ASN enrichment, MFA signals, IP reputation, device cookies, audit logging, and a streaming platform such as Kafka or Kinesis.
- The API stores profiles in memory. A production service should use a persistent data store such as PostgreSQL, Redis, or DynamoDB.
