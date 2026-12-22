# AI-NIDS · AI-Powered Network Intrusion Detection System

[How it works](#how-it-works) · [Classroom demo](#classroom-demo) · [Results](#results) · [Viva questions](#viva-questions) · [Run locally](#run-locally)

**How can we distinguish a routine DNS lookup from a possible flood when both use UDP port 53?** AI-NIDS looks at how many packets travel in each direction, how quickly they arrive and how much data they carry. It combines machine learning with traffic rules to flag suspicious activity and show the evidence behind each decision.

The goal is to help an analyst decide **which network conversations deserve a closer look**. AI-NIDS records the endpoints, time, classification and risk score so a person can review the evidence before responding.

![AI-NIDS showing the manual UDP example, its recorded evidence, a Critical risk score of 85 and a separate Random Forest estimate](docs/images/udp-flow.png)

*The classroom example above uses typed measurements. No traffic was sent to the example addresses.*

## How it works

A **packet** is one unit of network traffic. A **flow** groups related packets travelling between two endpoints. For example, a computer asking for a website's IP address and the DNS server replying can form one flow. Looking at both directions lets the system distinguish an exchange from a stream of unanswered requests.

```mermaid
flowchart TD
    A[Local adapter or PCAP file] --> B[Group packets into flows]
    B -->|Eligible flows| C[XGBoost classifier]
    B -->|Flood or fallback| D[Rule assessment]
    E[Manual measurements] --> D
    E --> F[Random Forest estimate]
    C --> G[Risk score and alert policy]
    D --> G
    G --> H[SQLite flow and alert history]
    H --> I[React dashboard]
    F -.->|Shown separately| I
    classDef model fill:#e6f1ff,stroke:#3570b2,color:#123157
    classDef rule fill:#fff2d9,stroke:#b97617,color:#643907
    classDef output fill:#daf7eb,stroke:#28785d,color:#123e30
    class C,F model
    class D rule
    class I output
```

| Stage | What the project does |
| --- | --- |
| Capture | [Scapy and the packet parser](backend/app/network/packet_parser.py) read headers from an authorized adapter or a saved packet capture (PCAP). |
| Measure | The [flow extractor](backend/app/network/flow_extractor.py) pairs IP addresses, ports and protocol in both directions. It uses the opening TCP SYN when available to identify the initiator. |
| Classify | The [predictor](backend/app/ml/predictor.py) checks for UDP Flood, ICMP Flood and SYN burst patterns. For other eligible flows, XGBoost combines the outputs of decision trees to assign a class. |
| Prioritize | The [risk engine](backend/app/services/risk_engine.py) uses the class, available model confidence, packet rate, destination port and TCP flags to calculate a score from 0 to 100. |
| Investigate | FastAPI serves SQLite records and streams monitoring updates over a WebSocket. The React dashboard shows timelines, endpoints, evidence and grouped alerts. |

<details>
<summary>What are the 18 model inputs?</summary>

| Scope | Six measurements |
| --- | --- |
| Whole flow | Duration, IP protocol, service port, initial TCP window, shortest packet gap, longest packet gap |
| Client direction | Packet count, total payload bytes, minimum payload size, maximum payload size, standard deviation of payload size, time span |
| Service direction | The same six measurements for the other direction |

Training and inference use the [same feature definitions](backend/app/cic_features.py). The lower port determines the service side for these inputs.

</details>

## Classroom demo

**A 30-second introduction**

> AI-NIDS helps an analyst spot suspicious activity in network traffic. It groups individual packets into conversations called flows. I’ll show two examples on the same port. In the first, a DNS server replies to a request. In the second, thousands of packets arrive with no replies. We’ll see what the model predicts, which rule triggers an alert and how an analyst can check the evidence.

[Set up the project](#run-locally) and open the dashboard. These two examples use the same destination port. Neither requires Wi-Fi capture or a live attack.

### 1. Follow a DNS request and reply

<details>
<summary>Generate a two-packet example on your computer</summary>

Run this PowerShell block from the repository root after installing the backend dependencies. It writes a synthetic DNS question and answer to `classroom-dns.pcap` using example addresses. If the file already exists, reuse it.

```powershell
@'
from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, wrpcap

client, server = "192.0.2.10", "192.0.2.53"
name = "college.example."
query = IP(src=client, dst=server)/UDP(sport=53000, dport=53)/DNS(id=1, qd=DNSQR(qname=name))
reply = IP(src=server, dst=client)/UDP(sport=53, dport=53000)/DNS(
    id=1, qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata="192.0.2.80"))
query.time = int(query.time)
reply.time = query.time + 0.025
with open("classroom-dns.pcap", "xb") as output:
    wrpcap(output, [query, reply])
'@ | .\backend\.venv\Scripts\python.exe -
```

</details>

1. Open **PCAP Analysis**, select `classroom-dns.pcap` and click **Analyze capture**.
2. Point out that **2 packets** became **1 flow**. The bundled XGBoost model classified it as **BENIGN**, scored it **5/100** and created **0 alerts**.
3. Open **Network Traffic**, select **BENIGN**, then expand **Flow explanation · TreeSHAP**. Positive contributions raised the model's raw score for the selected class. Negative ones lowered it.

<details>
<summary>View the 18 contributions for this example</summary>

![Expanded DNS flow with one request, one reply and 18 signed TreeSHAP contributions](docs/images/dns-explanation.png)

Here the protocol raised the raw score for BENIGN while the service port lowered it slightly. These are contributions to the raw model score before calibration. The displayed confidence rounds to 100.0% for this example. Rounding does not guarantee a correct prediction.

</details>

### 2. Compare a one-way UDP flow

Go to **ML Detections → Network flow**. Enter these measurements, leave the advanced fields blank and click **Run prediction**.

| Field | Value | Field | Value |
| --- | --- | --- | --- |
| Source IP | `192.0.2.60` | Destination IP | `192.0.2.20` |
| Source port | 52000 | Destination port | 53 |
| Forward packets | 20000 | Reverse packets | 0 |
| Duration (seconds) | 0.4 | Total bytes | 1200000 |
| IP protocol number | 17 (UDP) | | |

The recorded assessment is **UDP Flood · Critical · 85/100**. Dividing 20,000 packets by 0.4 seconds gives **50,000 packets per second**, with no replies. The flood rule assigns 75 risk points and the high rate adds 10.

The **95.7%** shown separately in the screenshot is the Random Forest model's confidence for this example. That model learned from synthetic summaries. The recorded rule assessment has no model confidence, and the 85-point score expresses investigation priority.

Submit the same example again within five minutes. With the default settings and a fresh history, **Attack investigations** shows one alert with a count of **2**. Both observations remain in **Network Traffic**. Open the alert to review the time range and evidence, or choose **Export CSV**.

### 3. Show the monitoring view

Choose **Start monitoring → Simulated traffic → Start demo** in the native app. Watch the session count change, inspect **Network Traffic**, then choose **Stop demo**. Simulation generates sample records locally. The two examples above give repeatable results for a presentation.

## Results

The selected capture model, **XGBoost (4096 bins)**, achieved **94.49% macro-F1** across the eight classes present in the CIC-IDS2017 test split. The test contained 493,155 labeled flows held back from training and validation. These results measure the capture classifier. The manual form and header rules have separate decision paths.

### How to explain the numbers

Consider the **Web Attack** class. The [confusion matrix](backend/models/model_metrics.json) records 794 correct detections, 91 missed web attacks and 88 other flows incorrectly labeled Web Attack.

| Metric | Question it answers | Web Attack result |
| --- | --- | ---: |
| Precision | Of the 882 flows labeled Web Attack by the model, how many were correct? | 794 / 882 = **90.02%** |
| Recall | Of the 885 actual web attacks, how many did the model find? | 794 / 885 = **89.72%** |
| F1 | What is the harmonic mean of precision and recall? | **89.87%** |

**Macro-F1** gives equal weight to each class with test examples. This matters because 380,016 test flows were benign and only 885 were web attacks. An overall accuracy figure alone could hide poor results on smaller classes.

<details>
<summary>Per-class results for all nine model labels</summary>

Support counts the true examples of each class. DDoS had zero support in this split and contributes nothing to the macro-F1 calculation. The scores for Infiltration and Other come from just five examples combined.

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

</details>

### What changed after retraining?

| Measure | Previous model at `bf7f002` | Calibrated model |
| --- | ---: | ---: |
| CIC-IDS2017 supported macro-F1, eight classes | 0.9314 | **0.9449** |
| Web Attack F1 | 0.8492 | **0.8987** |
| Web Attack precision, flows up to three seconds | 0.5455 | **0.8133** |
| Web Attack recall, flows up to three seconds, 66 positives | 0.4545 | **0.9242** |
| CSE-CIC-IDS2018 sample macro-F1, two classes | 0.6031 | **0.9086** |

On a [separate sample of 65,126 flows from 2018](docs/evaluation.md), the updated model detected **3,357 of 4,642 DDoS flows**, up from 631. It also flagged **1,462 benign flows**, up from 876. This illustrates the cost of catching more attacks. That sample contains only benign and DDoS traffic from one day, so it cannot establish Web Attack performance.

### Training data and deployment checks

The project uses the eight [CIC-IDS2017 labeled flow tables](https://www.unb.ca/cic/datasets/ids-2017.html) by Sharafaldin, Lashkari and Ghorbani, from [this Parquet revision](https://huggingface.co/datasets/bvsam/cic-ids-2017/tree/70bac6246d99cf046186a02e1cce6883e2ffe7ea/traffic_labels). The preparation script separates five-minute windows across partitions. It samples 20% of eligible training records and retains extra rare examples in training only.

1. **Train on 365,317 flows.** Fit candidate tree models to the 18 features in `cic-payload-v2`.
2. **Validate on 449,448 flows.** Select the model using macro-F1 and Web Attack F1. Fit isotonic calibration to align model scores with observed outcomes, then choose class-specific thresholds.
3. **Test on 493,155 flows.** Report performance on the held-out partition and check whether the model qualifies for deployment.

The [deployment checks](backend/app/cic_features.py) require supported macro-F1 of at least 0.85. Web Attack precision and recall must each reach 0.50 with at least 20 positives both overall and on flows up to three seconds. Each class with at least 20 examples needs recall of 0.20 or higher.

See the [reproduction commands](docs/ml-pipeline.md), [model metrics and precision-recall curves](backend/models/model_metrics.json) and [cross-dataset evaluation](docs/evaluation.md).

## Viva questions

**Why combine rules and machine learning?** A rule can identify an obvious one-way burst and state exactly why it triggered. The model learns combinations of timing, packet sizes and direction that would be difficult to specify by hand. The dashboard identifies the method used for each assessment.

**Why can the manual estimate and recorded assessment differ?** The Random Forest estimates a class from six summary measurements. The manual assessment can also use evidence such as failed sign-ins or recent submissions. A single short connection, for example, provides little evidence of a port scan.

**Does the system block attackers?** No. It is a network intrusion detection system (NIDS). It records suspicious activity for human review. Automatically blocking traffic would require a separate response policy and a way to recover from false alarms.

**Can one flow prove a DDoS attack?** DDoS means distributed denial of service. A model can flag a likely DDoS flow, but confirmation requires evidence from multiple sources and the target service. A shared destination port alone is insufficient.

**Will the same scores hold on campus Wi-Fi?** That remains untested. A local adapter sees only part of the network, encrypted traffic limits what can be inferred, and hosts or campaigns can recur across dataset partitions. A useful next experiment is to collect authorized, independently labeled campus flows and measure missed attacks and false alarms per hour. The app never automatically retrains on its own predictions.

## Run locally

Use Python 3.12, Node.js 24 and PowerShell. For a new checkout, start with the following commands. If you already have the project, start in its root folder.

```powershell
git clone https://github.com/sanjxi/ids-ai.git
Set-Location ids-ai
```

**Install the backend**

```powershell
py -3.12 -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
if (!(Test-Path backend\.env)) { Copy-Item backend\.env.example backend\.env }
```

After installing the frontend dependencies with `npm --prefix frontend ci`, run `Start-AI-NIDS.cmd` from the project folder on Windows. It waits for the API to start before opening the dashboard with local analyst access. Keep the window open while you use the app. To start the services separately, follow the two terminal commands below.

**Terminal 1 · FastAPI**

```powershell
Set-Location backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8006
```

**Terminal 2 · React** (start at the repository root)

```powershell
npm --prefix frontend ci
$env:VITE_API_BASE_URL = 'http://127.0.0.1:8006/api'
npm --prefix frontend run dev -- --host 127.0.0.1
```

Open [the dashboard](http://127.0.0.1:3000) on the same computer. The dashboard and [interactive API docs](http://127.0.0.1:8006/docs) work without a key.

For the capture demo, check [API health](http://127.0.0.1:8006/api/health) and verify that `model_loaded` is true and `degraded` is false. The loader checks the manifest against the [external digest](backend/model_metrics.sha256), then verifies the model bytes before deserialization. A missing or rejected model leaves header rules available. Install only trusted artifacts.

### Monitoring and exports

- **Local Wi-Fi** · On Windows, install Npcap and grant capture permission for an authorized adapter. Choose **Start monitoring → Local interface**, select the adapter and click **Start capture**. Monitoring uses three-second intervals for up to 15 minutes. TCP predictions can use earlier intervals without counting packets twice in the graph.
- **Saved captures** · Upload `.pcap` or `.pcapng` files up to 50 MiB in **PCAP Analysis**. Use **Download JSON report** to save the results.
- **Alert grouping** · Open alerts with the same known source IP, destination IP, attack type and input source share a rolling window. Set `ALERT_GROUP_SECONDS` in `backend/.env` from 0 to 86400. The default is 300 and 0 disables grouping. Groups retain the first and last observation times, count and peak-risk evidence.
- **Data handling** · CSV exports may contain sensitive endpoints. The live training export leaves the label blank for independent review. MITRE ATT&CK links suggest possible techniques to investigate.
- **URL and screen checks** · The other **ML Detections** formats inspect a URL string or read English warning text from one selected frame locally. They are separate from the network classifier.

### Authentication and audit

Local requests run as `local-dashboard` with analyst permissions. The API checks the client address, host and browser origin. Anyone using this computer can access traffic history, change settings and start monitoring. Keep the services on loopback and do not forward them to another network. Set `LOCAL_DASHBOARD=False` for an API-only deployment that requires keys.

Remote API clients and admin operations still need a key. To set up optional keys, run `.\backend\.venv\Scripts\python.exe backend\create_api_keys.py` from the project root, save the private keys securely and put only the printed `API_KEYS` line in `backend/.env`. Restart the backend. Send a key in `X-API-Key` over loopback or trusted TLS. See the [API reference](docs/api.md) for deletion previews.

| Operation | Access |
| --- | --- |
| `GET /api/health` | Public |
| Read data, analyze flows, export CSVs, change alert status or alert settings, delete traffic history | Analyst or admin |
| Delete an individual alert or matching alerts | Admin only |

Each successful deletion or alert status update writes the operator, action, filters, affected row count and time to `audit_log` in the same database transaction. Back up the SQLite database before upgrading. Startup applies additive schema changes. `DEBUG` and demo seeding default to false.

### Docker Compose

Run these commands from the project root after creating `backend/.env`.

```powershell
docker compose --env-file backend/.env up --build -d --wait
docker compose ps
```

Compose binds the dashboard to `127.0.0.1:3000` and the API to `127.0.0.1:8000`. Stop the native dashboard first. The backend runs as UID 10001 with SQLite on a named volume and models mounted read-only. Use the native backend for host Wi-Fi capture. The frontend proxies `/api` over the containers' shared loopback interface. Capture inside Docker sees container interfaces only. Stop with `docker compose --env-file backend/.env down`.

## Tests and layout

Run these checks from the project root.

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
| `backend/app/` | HTTP and WebSocket routes, authentication, state, audit and risk scoring |
| `backend/app/network`, `backend/app/ml` | Packet parsing, flow aggregation, verified inference and explanations |
| `backend/models`, `backend/model_metrics.sha256` | Deployed artifacts, metrics and separate trust pin |
| `ml/training` | Data preparation, training, calibration and cross-dataset evaluation |
| `frontend/src`, `tests`, `.github/workflows` | React UI, Python tests and automated checks |

## Documentation and credits

[System architecture](docs/architecture.md) · [API reference](docs/api.md) · [Training pipeline](docs/ml-pipeline.md) · [Project report](docs/project-report.md)

This project builds on the [original AI-Powered Network Intrusion Detection System by Rojith PJ](https://github.com/rojith-labs/AI-Powered-Network-Intrusion-Detection-System).
