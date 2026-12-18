# AI-NIDS

AI-NIDS is a FastAPI and React network intrusion detection dashboard. Use it to inspect an authorized local interface, upload a PCAP, or review flow measurements. The dashboard separates model predictions, header rules and manual assessments. It records evidence for review and does not block traffic.

## Run locally

Use Python 3.12 and Node.js 24. In PowerShell, start at the repository root. Keep an existing `backend/.env` if you have one.

```powershell
py -3.12 -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
if (!(Test-Path backend\.env)) { Copy-Item backend\.env.example backend\.env }
.\backend\.venv\Scripts\python.exe backend\create_api_keys.py
```

The last command generates two independent keys locally. Save the client keys in a password manager. Copy only the printed `API_KEYS=...` line into `backend/.env`, replacing the empty entry. The helper does not edit files. You can change the owner names to identify individual operators. To rotate one key, replace only that owner's record and restart the backend.

Use a separate terminal for each service.

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8006
```

```powershell
npm --prefix frontend ci
$env:VITE_API_BASE_URL = 'http://127.0.0.1:8006/api'
npm --prefix frontend run dev -- --host 127.0.0.1
```

Open [the dashboard](http://127.0.0.1:3000) and enter a client key. Refreshing the page clears the in-memory key. Check [health](http://127.0.0.1:8006/api/health) for `model_loaded` and `degraded`. [Interactive API docs](http://127.0.0.1:8006/docs) support the same key through **Authorize**.

### Authentication and audit

The server reads a JSON map of owner names to `role` and `sha256` (lowercase hex digest of the raw key). An empty map disables protected access. Send the raw key in `X-API-Key` over loopback or a trusted TLS connection. Keep secrets out of URLs, source control and browser build variables. The [API reference](docs/api.md) covers WebSocket authentication and deletion previews.

| Operation | Access |
| --- | --- |
| `GET /api/health` | Public |
| Read data, analyze flows, export CSVs, change alert status or alert settings, delete traffic history | Analyst or admin |
| Delete an individual alert or matching alerts | Admin only |

Each successful deletion or alert status update writes the operator, action, filters, affected row count and time to `audit_log` in the same database transaction. Back up the SQLite database before upgrading. Startup applies additive schema changes. `DEBUG` and demo seeding default to false.

### Docker Compose

With the same key configuration, run the following from the root.

```powershell
docker compose --env-file backend/.env up --build -d --wait
docker compose ps
```

Compose binds the dashboard to `127.0.0.1:3000` and the API to `127.0.0.1:8000`. Stop the native dashboard first. The backend runs as UID 10001 with SQLite on a named volume and models mounted read-only. Use the native backend for host Wi-Fi capture. The container has a separate network namespace and monitoring requires a loopback client. Stop with `docker compose --env-file backend/.env down`.

## Inspect traffic

1. On Windows, install Npcap and allow the backend to read the intended adapter. Open **Start monitoring**, choose **Local interface**, select the authorized adapter, then **Start capture**. Use demo mode for simulated traffic.
2. Check the traffic graph and flow history. Live monitoring processes three-second intervals for up to 15 minutes. A TCP prediction can use prior intervals without counting those packets again in the graph. The training CSV contains the current interval and an empty label for independent review.
3. Review an alert's source, time range, count, peak risk and evidence. Matching active alerts with known endpoints are grouped within the same input source by source IP, destination IP and attack type. Set `ALERT_GROUP_SECONDS` from 0 to 86400 in `backend/.env`. The default rolling window is 300 seconds and 0 disables grouping.
4. For offline analysis upload a `.pcap` or `.pcapng` file up to 50 MiB. Manual flow summaries omit many measured features. They use rules and can show a separate summary-model estimate. A blank field is not evidence that its value is zero.

## Results

The shipped **XGBoost (4096 bins)** capture model uses `cic-payload-v2`. These are classifier results on **493,155 held-out CIC-IDS2017 flows**. Support is the number of true examples. Macro-F1 averages only classes present in each test set.

| Class | Support | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| BENIGN | 380,016 | 0.9995 | 0.9990 | 0.9992 |
| Botnet | 206 | 0.6082 | 0.7913 | 0.6878 |
| Brute Force | 1,841 | 0.9940 | 0.9957 | 0.9948 |
| DDoS | 0 | — | — | — |
| DoS | 109,906 | 0.9983 | 0.9996 | 0.9990 |
| Infiltration | 4 | 1.0000 | 1.0000 | 1.0000 |
| Other | 1 | 1.0000 | 1.0000 | 1.0000 |
| Port Scan | 296 | 0.9830 | 0.9764 | 0.9797 |
| Web Attack | 885 | 0.9002 | 0.8972 | 0.8987 |

| Measure | Previous model at `bf7f002` | Calibrated model |
| --- | ---: | ---: |
| CIC-IDS2017 supported macro-F1, eight classes | 0.9314 | **0.9449** |
| Web Attack F1 | 0.8492 | **0.8987** |
| Web Attack precision, flows up to three seconds | 0.5455 | **0.8133** |
| Web Attack recall, flows up to three seconds, 66 positives | 0.4545 | **0.9242** |
| CSE-CIC-IDS2018 sample macro-F1, two classes | 0.6031 | **0.9086** |

On the [2018 transfer sample](docs/evaluation.md), DDoS recall rose from 13.59% to 72.32%. False alarms on 60,484 benign flows also rose from 876 to 1,462. This tradeoff matters when setting alert thresholds. The comparison includes changes to the estimator, probability calibration and decision thresholds.

### Training data and deployment checks

Training used 365,317 flows and validation used 449,448 from the eight [CIC-IDS2017 labeled flow tables](https://www.unb.ca/cic/datasets/ids-2017.html) by Sharafaldin, Lashkari and Ghorbani, via this [Parquet revision](https://huggingface.co/datasets/bvsam/cic-ids-2017/tree/70bac6246d99cf046186a02e1cce6883e2ffe7ea/traffic_labels). Five-minute groups separate the partitions. The 20% sample and extra rare examples apply to training alone. See [training and reproduction](docs/ml-pipeline.md) and the [metrics, PR curves, calibration and confusion matrix](backend/models/model_metrics.json).

Publication and loading require supported macro-F1 of at least 0.85. Web Attack precision and recall must each reach 0.50 with at least 20 positives both overall and on flows of at most three seconds. Classes with at least 20 positives must reach recall of 0.20. The loader checks the external `backend/model_metrics.sha256` pin, the manifest and model bytes before deserialization. Protect the pin with the application code. Only install trusted artifacts. A missing or rejected capture model leaves header rules available and marks health degraded.

### Limitations

- Neither dataset measures accuracy on your Wi-Fi. Campaigns and hosts may recur across time groups. Four Infiltration examples and one Other example give very little evidence, and DDoS was absent from the 2017 test split.
- Encrypted payloads, incomplete captures and short flows limit classification. A single flow cannot prove a distributed attack, a compromised account or an application exploit. The additional UDP Flood, ICMP Flood and SYN burst labels come from rules.
- Confidence describes a prediction. F1 describes a labeled set. TreeSHAP contributions sum with the base value to an XGBoost class margin before calibration. ATT&CK links suggest what to investigate. Neither establishes intent.
- The CSV export contains potentially sensitive endpoints. Keep it local and review labels independently before any retraining. There is no automatic training on live predictions.

## Tests and layout

```powershell
.\backend\.venv\Scripts\python.exe -m pytest -q tests --cov=backend/app --cov-fail-under=80
.\backend\.venv\Scripts\ruff.exe check backend/app ml/training tests
npm --prefix frontend test
npm --prefix frontend run lint
npm --prefix frontend run build
```

Set `CICIDS_EVALUATION_CSV` to the prepared 2017 file to rerun the optional held-out evaluation. CI checks both images with Trivy, reports every high or critical finding and blocks findings with available fixes. It also runs dependency audits and CodeQL.

| Path | Purpose |
| --- | --- |
| `backend/app/api`, `security.py`, `models`, `services` | HTTP and WebSocket routes, authentication, state, audit and risk scoring |
| `backend/app/network`, `backend/app/ml` | Packet parsing, flow aggregation, verified inference and explanations |
| `backend/models`, `backend/model_metrics.sha256` | Deployed artifacts, metrics and separate trust pin |
| `ml/training` | Data preparation, training, calibration and cross-dataset evaluation |
| `frontend/src`, `tests`, `.github/workflows` | React UI, Python tests and automated checks |

See [architecture](docs/architecture.md) for the data path. This project builds on the [original AI-Powered Network Intrusion Detection System by Rojith PJ](https://github.com/rojith-labs/AI-Powered-Network-Intrusion-Detection-System).
