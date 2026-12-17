# AI-NIDS API

The Windows commands in the README serve HTTP on `http://127.0.0.1:8006`. All application routes below start with `/api`. Swagger UI includes the full request and response schemas. [Open local API documentation](http://127.0.0.1:8006/docs)

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Check database connectivity and which estimator is loaded. |
| GET | `/api/dashboard` | Retrieve the flow summary, reported alert categories, hourly timeline and recent alerts for a source and time range. |
| GET | `/api/alerts` | Search and paginate alerts by source, age, severity, triage status and category. |
| GET | `/api/alerts/{id}` | Inspect endpoints, capture or event time, source, recorded evidence, classification method and risk score. |
| POST | `/api/alerts/{id}/status` | Set triage status using a JSON body such as `{"status":"Investigating"}`. |
| GET | `/api/alerts/deletion-preview` | Preview matching alerts across all pages using the list filters. |
| DELETE | `/api/alerts` | Confirm the same filters, `selection` and `through_id` from the preview. A changed selection returns 409. |
| DELETE | `/api/alerts/{id}` | Remove a single alert using its timestamp including timezone. Traffic history is preserved. |
| GET | `/api/traffic` | Search flow records, including benign traffic and classifications that generated no alert. |
| GET | `/api/traffic/live/timeline` | Read 15 UTC minute buckets of live flow, packet and byte counts. |
| GET | `/api/traffic/live/training.csv` | Download up to 5,000 measured flows with empty labels for independent review. |
| DELETE | `/api/traffic/{id}` | Remove one flow using its timestamp including timezone. |
| DELETE | `/api/traffic` | Remove all flow history across sources. Alerts are preserved. |
| GET | `/api/settings/alerts` | Read the saved automatic-alert policy. |
| PUT | `/api/settings/alerts` | Save the automatic-alert policy, for example `{"enabled":true,"threshold":40}`. |
| POST | `/api/predict` | Classify a manually supplied flow and save a record with source `manual`. |
| POST | `/api/analyze-pcap` | Analyze a multipart upload using the form field `file`. |
| GET | `/api/analytics` | Read all-time traffic and alert counts. The model-confidence histogram covers identified model alerts from non-demo sources. |
| GET | `/api/models` | Read loaded model metadata, class labels and available training metrics. |
| GET | `/api/monitoring/interfaces` | List local capture interfaces as `{"interfaces":[{"id":"…","name":"…"}]}`. |
| WS | `/api/ws/monitoring` | Start a monitoring session. Choose a local interface or generated demo traffic. |

## Investigations

`/dashboard`, `/alerts` and `/traffic` accept an optional `source` and `hours` (1–8760). Omit either parameter for all sources or all time. Time filters use the event time. A PCAP imported today with packets captured last week therefore appears in the corresponding historical interval.

| Source value | Meaning |
| --- | --- |
| `live` | Headers observed on a selected local adapter |
| `pcap` | Packets read from an imported capture file |
| `manual` | Flow measurements submitted to the prediction API |
| `demo` | Generated sample observations |
| `legacy` | Pre-upgrade record with unknown origin |

Alerts support `attack_type`, `severity`, `status` and `search`. Traffic supports `prediction`, `protocol` and `search`. Both lists return `items`, `page`, `limit`, `total` and `total_pages`. Pages start at 1. The default page size is 50 and the maximum is 200.

```http
GET /api/alerts?source=pcap&status=New&hours=168&page=1&limit=25
```

Use an alert ID from the response to retrieve its details. The recorded `evidence` contains measurements available at classification time. `detection_method` distinguishes a model decision from a heuristic, and `model_used` identifies the estimator or rule engine. Older records may have no recorded method or measurements. Confidence is meaningful for a model that returns probabilities. A rule match has no estimated class probability.

Triage accepts `New`, `Investigating`, `Resolved` and `False Positive`. The saved alert policy controls future records. With alerts enabled, non-benign classifications at or above the minimum score generate alerts. The default threshold is 20 on a 0–100 scale.

## Analysis inputs

The manual result includes `alert_generated` for the recorded assessment. Saved flow details include `detection_method`, `model_used` and `confidence`. A rule assessment has null confidence in history. Records created before these fields were added keep nulls for unknown values.

The manual prediction response includes `summary_estimate` when the basic Random Forest artifact is installed. It uses duration, forward and reverse packet counts, total bytes, destination port and protocol. Its confidence is the model's probability estimate for the selected class. The displayed macro F1 averages F1 across classes on a separate test split. The bundled model uses generated flows. The recorded assessment in `prediction` also uses any available authentication, multi-flow or advanced feature evidence.

From the project root, run `python ml/training/train_summary.py --dataset labeled_flows.csv` with the backend Python environment. The CSV needs `flow_duration`, `fwd_pkts_count`, `bwd_pkts_count`, `total_bytes`, `destination_port`, `protocol` and `label`. The trainer reserves 25% of the rows for a stratified test set, saves the model and records its test macro F1. Restart the backend after retraining. Omitting the dataset argument trains on the bundled synthetic profiles.

For manual predictions, send JSON with at least `flow_duration`, `fwd_pkts_count`, `bwd_pkts_count` and `total_bytes`. Supply the remaining available measurements for a representative classification. At least one packet is required. The response includes `prediction`, `detection_method`, `model_used`, `explanation`, `threat_score`, `severity` and any available global feature importance.

Omit unknown optional measurements. The API derives packet rate, byte rate, average size and mean interval when the totals allow it. Partial vectors use header rules. A `BENIGN` result from these rules appears as **No rule matched** in the form. A complete vector can use the loaded estimator. If authentication logs are available, the optional `failed_sign_ins` count can establish a brute-force indicator at five or more failures.

For basic TCP inputs the rules correlate manual submissions within five minutes of entry. Flood-like TCP traffic from one source can indicate DoS. A second source targeting the same destination address and port can indicate DDoS. Short connections from one source to three different ports on one destination can indicate a port scan. UDP and ICMP flood indicators use the protocol, packet rate, packet counts and direction.

PCAP analysis supports PCAP and PCAPNG. Successful reports identify `total_packets`, `analyzed_packets`, `skipped_packets`, `total_flows` and `alerts_generated`, and include per-flow classifications and measurements. Capture timestamps are preserved. File size is limited to 50 MiB by default, with a maximum of 100,000 packet records and 10,000 flows. Invalid or over-limit inputs fail before the batch commits. Uploads are temporary.

## Monitoring

Use the native backend for capture on the Windows host. Adapter discovery and monitoring require a local client, and browser clients must use an allowed local origin. For physical capture, read `/api/monitoring/interfaces` first, URL-encode the selected ID, and pass it in `interface`.

```text
ws://127.0.0.1:8006/api/ws/monitoring?mode=live&interface=<encoded-interface-id>
ws://127.0.0.1:8006/api/ws/monitoring?mode=demo
```

Each message contains `type` and `data`. `MONITOR_STATUS` reports the mode and session state. `TRAFFIC_FLOW` reports the latest flow from a committed batch, `batch_flow_count`, `batch_alert_count` and cumulative `dropped_packets` from the session buffer. Query `/api/traffic` to retrieve all persisted flows. `MONITOR_ERROR` carries a user-readable `detail`. Send `stop` and wait for the server to close the socket to receive the last partial batch. Disconnecting also stops collection. The time limit is 15 minutes.
