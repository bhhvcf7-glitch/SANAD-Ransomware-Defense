# Local API contract

Base URL: `http://127.0.0.1:8766` (configurable). No remote binding is supported. Responses are JSON unless specified. The browser must send an exact local Host header.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/session` | Obtain startup-scoped mutation token |
| GET | `/api/snapshot` | Current assessments, mode, history, timeline, recent metadata events, limits and counters |
| GET | `/api/benchmark` | Deterministic synthetic scenario outcomes |
| GET | `/api/report.json` | Snapshot as downloadable JSON |
| GET | `/api/report.csv` | Incident transitions as downloadable CSV |
| POST | `/api/scenario` | `{ "scenario": "quiet" | "office" | "backup" | "incident" }` |
| POST | `/api/contain` | `{}`; only active critical synthetic incident, pauses replay |
| POST | `/api/resume` | `{}`; only after lab pause |

POST requires `Content-Type: application/json`, the exact local `Origin` and `X-SANAD-Token`. Bodies must be at most 2,048 bytes. Invalid actions return 400, denied origin/token/host 403, unknown paths 404. Responses include no-store and browser security headers. The token is not enterprise authentication; local applications and local users are outside its trust boundary. Do not expose the server via a reverse proxy or public tunnel.

Assessment fields: `actor`, `source`, `score`, `severity`, `event_count`, `rate`, `unique_paths`, `destructive_fraction`, `canary`, `contributions`, `recommendation`. `source=directory` has **no PID attribution**; `source=synthetic` is replay metadata. All path display for the directory source is withheld. The report reflects volatile session state rather than a tamper-proof journal.
