# API quick reference

All paths below are relative to `/api`. Start with [local setup and roles](../README.md#authentication-and-audit). The running server exposes its complete request and response schemas at `/docs`.

`GET /health` is public. Local dashboard requests receive analyst access without a key when `LOCAL_DASHBOARD` is enabled (the default). Other clients must supply `X-API-Key`. A missing required key or an invalid key returns 401. Insufficient privileges return 403. Use `GET /me` to check your name and role. When reporting a server error, include the `X-Request-ID` response header.

## Investigation

| Method and path | Purpose |
| --- | --- |
| `GET /dashboard`, `GET /analytics`, `GET /models` | Summaries and model metadata |
| `POST /predict` | Analyze one JSON flow summary, in seconds, bytes, packet counts and numeric IP protocol |
| `POST /analyze-pcap` | Upload multipart field `file` with a PCAP or PCAPNG |
| `GET /traffic`, `GET /traffic/live/timeline` | Browse flows and recent live activity |
| `GET /traffic/live/training.csv` | Export up to 5,000 recent live rows with an empty label. Older rows can lack payload fields |
| `GET /alerts`, `GET /alerts/{id}` | Browse alert groups and inspect evidence |
| `GET /alerts/export.csv` | Stream matching groups with count, first and last timestamps, risk and candidate ATT&CK ID |
| `GET /settings/alerts`, `PUT /settings/alerts` | Read or update alert settings |

Use `severity`, `status`, `attack_type`, `search`, `source` and `hours` to filter the alerts list, export and preview. The CSV covers all matching pages. Both roles can update status with `POST /alerts/{id}/status` and a body such as `{"status":"Investigating"}`. Allowed values are New, Investigating, Resolved and False Positive.

## Deletions

- For a single alert, an admin sends `DELETE /alerts/{id}` with the displayed timezone-aware `timestamp` as a query parameter. A stale or missing row returns 404.
- To remove a group of alerts, first request `GET /alerts/deletion-preview` with the intended filters. Review `count`. If nonzero, an admin can pass the same filters, `through_id` and `selection` from that preview to `DELETE /alerts`. Later IDs are excluded. Changed matched rows trigger rollback and 409. Review a fresh preview before retrying.
- Both roles can remove one flow with `DELETE /traffic/{flow_id}` and its timezone-aware `timestamp`, or clear all flow history with `DELETE /traffic`. Traffic and alert deletions are independent.

## Local monitoring

List adapters with `GET /monitoring/interfaces`. Connect to `/api/ws/monitoring?mode=demo` for simulated data or use `mode=live` and the URL-encoded `interface` identifier. These endpoints check loopback access and origin. The local dashboard uses the `ids-ai` WebSocket subprotocol without a credential. If local access is disabled, local API clients must also send the API key header or a second subprotocol `key.<raw-url-safe-key>`. The server negotiates only `ids-ai`. Keep those headers out of proxy logs. Close the socket to stop monitoring.
