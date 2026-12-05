# 🛡️ AI-Powered Network Intrusion Detection System

> An intelligent, machine-learning-based defensive cybersecurity platform for detecting, classifying, analyzing, and visualizing suspicious network activity.

![AI-NIDS](https://img.shields.io/badge/AI--NIDS-Network%20Security-blue)
![Python](https://img.shields.io/badge/Python-3.11+-yellow)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-green)
![React](https://img.shields.io/badge/React-Frontend-61DAFB)
![Machine Learning](https://img.shields.io/badge/Machine%20Learning-Scikit--learn-orange)
![XGBoost](https://img.shields.io/badge/XGBoost-ML-red)
![SQLite](https://img.shields.io/badge/Database-SQLite-lightgrey)
![License](https://img.shields.io/badge/License-MIT-purple)

---

# 📌 Table of Contents

* [Overview](#-overview)
* [Problem Statement](#-problem-statement)
* [Why This Project](#-why-this-project)
* [Objectives](#-objectives)
* [Key Features](#-key-features)
* [How the System Works](#-how-the-system-works)
* [System Architecture](#-system-architecture)
* [Machine Learning Pipeline](#-machine-learning-pipeline)
* [Network Traffic Analysis](#-network-traffic-analysis)
* [Attack Detection](#-attack-detection)
* [Threat Scoring](#-threat-scoring)
* [Explainable AI](#-explainable-ai)
* [PCAP Analysis](#-pcap-analysis)
* [Real-Time Monitoring](#-real-time-monitoring)
* [SOC Dashboard](#-soc-dashboard)
* [Technology Stack](#-technology-stack)
* [Project Structure](#-project-structure)
* [Dataset](#-dataset)
* [Installation](#-installation)
* [Backend Setup](#-backend-setup)
* [Frontend Setup](#-frontend-setup)
* [ML Model Training](#-ml-model-training)
* [Running the Application](#-running-the-application)
* [API Documentation](#-api-documentation)
* [Database](#-database)
* [Testing](#-testing)
* [Example Workflow](#-example-workflow)
* [Security](#-security-considerations)
* [Limitations](#-limitations)
* [Future Enhancements](#-future-enhancements)
* [Project Use Cases](#-project-use-cases)
* [Learning Outcomes](#-learning-outcomes)
* [Ethical Use](#-ethical-use)
* [Final project summary](#-final-project-summary)
* [Author](#-author)

---

# 🚀 Overview

**AI-Powered Network Intrusion Detection System (AI-NIDS)** is a defensive cybersecurity application that combines **Artificial Intelligence, Machine Learning, network traffic analysis, and a Security Operations Center (SOC)-style web dashboard**.

Traditional intrusion detection systems often rely heavily on predefined signatures and manually configured rules. These approaches can be useful for known threats but may have difficulty identifying previously unseen or changing traffic patterns.

AI-NIDS approaches the problem using machine learning.

The system analyzes network traffic, extracts meaningful network-flow characteristics, and provides a machine-learning prediction about whether the traffic appears normal or suspicious.

When suspicious activity is identified, the system can:

* Classify the traffic into an available attack category.
* Calculate model confidence.
* Generate a project-defined threat score.
* Assign a severity level.
* Create a security alert.
* Store the event in a database.
* Display the event through a web-based SOC dashboard.
* Provide analytical information about detected traffic.

The project is designed primarily for **authorized networks, cybersecurity laboratories, educational environments, and defensive security research**.

---

# 🎯 Problem Statement

Modern networks generate a huge amount of traffic every second.

Manually examining every network connection is impractical.

A security analyst may need to determine:

* Which traffic is normal?
* Which traffic is suspicious?
* Which source is generating unusual activity?
* What type of attack might be occurring?
* How severe is the event?
* How confident is the detection?
* Which network characteristics contributed to the prediction?

A system that automatically analyzes traffic and highlights potentially malicious patterns can help reduce the amount of manual analysis required.

Therefore, this project aims to develop an AI-powered network intrusion detection platform capable of analyzing network-flow information and presenting potential security events in an understandable dashboard.

---

# 💡 Why This Project?

This project combines two major areas:

### 🤖 Artificial Intelligence / Machine Learning

Machine learning is used to identify patterns in network traffic.

### 🛡️ Cybersecurity

The system applies those predictions to defensive network monitoring and security alerting.

This combination makes the project useful for demonstrating practical knowledge in:

* Artificial Intelligence
* Machine Learning
* Cybersecurity
* Network Security
* Data Science
* Backend Development
* Frontend Development
* Database Management
* Data Visualization
* Explainable AI

---

# 🎯 Objectives

The main objectives are:

1. Build an intelligent network intrusion detection platform.
2. Analyze network traffic using flow-level information.
3. Extract useful features from network traffic.
4. Train machine-learning models using cybersecurity datasets.
5. Detect normal and suspicious traffic.
6. Classify available attack categories.
7. Calculate a transparent project-defined risk score.
8. Generate security alerts.
9. Store detection information in a database.
10. Provide an interactive SOC-style web dashboard.
11. Support PCAP file analysis.
12. Provide model performance analysis.
13. Implement basic Explainable AI.
14. Monitor an explicitly selected local interface or run a labeled simulated session.

---

# ✨ Key Features

## 🖥️ 1. SOC Dashboard

The dashboard provides a centralized view of network security.

It displays:

* Total traffic volume
* Total flows
* Normal traffic
* Suspicious traffic
* Security alerts
* Critical alerts
* Attack distribution
* Traffic trends
* Protocol distribution
* Recent alerts

---

## 📦 2. PCAP Analysis

Users can upload:

```text
.pcap
.pcapng
```

The system processes the capture and extracts network-flow information.

The result can include:

* Packet count
* Flow count
* Traffic statistics
* Predictions
* Attack categories
* Confidence
* Threat score
* Severity

---

## 🤖 3. Machine Learning Detection

The system supports multiple ML algorithms.

Examples:

* Logistic Regression
* Random Forest
* XGBoost

Models are trained and evaluated using actual dataset results.

The system does not hard-code detection results or fabricate model accuracy.

---

## 🚨 4. Attack Classification

Depending on the selected dataset, the system can work with categories such as:

* BENIGN
* DoS
* DDoS
* Port Scan
* Brute Force
* Botnet
* Web Attack
* Infiltration
* Other

The exact labels depend on the dataset used for training.

---

## 🎯 5. Threat Score

The application calculates a project-defined score between:

```text
0 – 100
```

Example severity mapping:

|  Score | Severity |
| -----: | -------- |
|   0–20 | Normal   |
|  21–40 | Low      |
|  41–60 | Medium   |
|  61–80 | High     |
| 81–100 | Critical |

This score is a project-specific risk indicator and should not be interpreted as an industry-standard severity score.

---

# 🔄 How the System Works

The complete workflow is:

```text
Network Traffic / PCAP
          │
          ▼
     Packet Parsing
          │
          ▼
     Flow Generation
          │
          ▼
   Feature Extraction
          │
          ▼
    Data Preprocessing
          │
          ▼
      ML Prediction
          │
          ▼
 ┌────────┴─────────┐
 │                  │
 ▼                  ▼
Normal          Suspicious
                    │
                    ▼
             Attack Classification
                    │
                    ▼
              Threat Scoring
                    │
                    ▼
              Alert Generation
                    │
                    ▼
                 Database
                    │
                    ▼
              SOC Dashboard
```

---

# 🏗️ System Architecture

```text
                  ┌──────────────────────┐
                  │   Network Traffic    │
                  │      / PCAP          │
                  └──────────┬───────────┘
                             │
                             ▼
                  ┌──────────────────────┐
                  │   Network Analyzer   │
                  │      Scapy/PCAP      │
                  └──────────┬───────────┘
                             │
                             ▼
                  ┌──────────────────────┐
                  │ Feature Extraction   │
                  └──────────┬───────────┘
                             │
                             ▼
                  ┌──────────────────────┐
                  │ ML Preprocessing     │
                  └──────────┬───────────┘
                             │
                             ▼
                  ┌──────────────────────┐
                  │    ML Classifier     │
                  │ Random Forest/XGB    │
                  └──────────┬───────────┘
                             │
                    ┌────────┴────────┐
                    ▼                 ▼
                 Normal           Suspicious
                                      │
                                      ▼
                              ┌──────────────┐
                              │ Risk Engine  │
                              └──────┬───────┘
                                     │
                                     ▼
                              ┌──────────────┐
                              │ Alert Engine │
                              └──────┬───────┘
                                     │
                                     ▼
                              ┌──────────────┐
                              │   SQLite DB  │
                              └──────┬───────┘
                                     │
                                     ▼
                              ┌──────────────┐
                              │ React SOC UI │
                              └──────────────┘
```

---

# 🧠 Machine Learning Pipeline

The trainer reads 24 configured features and a class label from each CSV row. A seeded split assigns examples from each class to training, validation and test sets in approximately 60/20/20 proportions. It fits Random Forest, XGBoost and Logistic Regression on the training set, selects the highest weighted F1 on the validation set, then evaluates the selected estimator on the untouched test set. Only Logistic Regression uses the fitted feature scaler.

---

# 🧹 Data Preprocessing

Map the dataset to the column names and units used by the flow extractor before training. The trainer requires finite numeric features and a nonempty `label` on every row. Supply at least two classes and at least three examples per class so each partition can represent every class. Remove duplicates and choose a dataset representative of the deployment when preparing the CSV.

---

# 🔬 Network Traffic Analysis

The system converts packet-level information into useful flow-level characteristics.

Examples include:

```text
Flow Duration
Forward Packet Count
Backward Packet Count
Total Bytes
Packet Rate
Bytes per Second
Average Packet Size
Minimum Packet Size
Maximum Packet Size
SYN Count
ACK Count
FIN Count
RST Count
Source Port
Destination Port
Protocol
Inter-arrival Time
```

These features provide the ML model with numerical information about network behavior.

---

# 🚨 Attack Detection

Suppose the system analyzes a flow:

```text
Packet Count      : Very High
Packet Rate       : Very High
Flow Duration     : Abnormal
SYN Count         : High
Destination Port  : 443
```

The ML model processes the features.

Example output:

```text
Prediction  : DDoS
Confidence  : 94.2%
```

The application then sends this information to the risk engine.

Important:

The model's prediction represents a machine-learning classification and should not automatically be treated as proof of an actual attack.

---

# 🎯 Threat Scoring

The risk engine combines the class, model confidence and flow indicators such as packet rate, TCP flags and service port. The alert threshold is configurable in **System Settings**.

Example:

```text
Prediction     : DDoS
Confidence     : 94.2%
Threat Score   : 92
Severity       : Critical
```

The scoring system is designed to make the dashboard easier to understand.

It is not intended to replace a professional incident-response process.

---

# 🧠 Explainable AI

Each new alert records the classifier or header rule that produced it and the available flow measurements, including forward and reverse packets, byte count, duration, packet rate and TCP flag counts. The manual prediction view can also display global feature importances saved with a tree model. Those importances describe training-wide behavior.

For example, an analyst investigating a **Brute Force** label can compare the event time and destination with failed logins in the service's authentication logs. A packet capture supplies network measurements. The service logs establish whether credentials were tried or accepted.

---

# 📦 PCAP Analysis

Open **PCAP Analysis**, select a `.pcap` or `.pcapng` file and run the analysis. The report counts supported and skipped packets, groups both directions of a conversation, and shows classifications, capture times and any generated alerts. Select a flow's prediction for its recorded evidence, or download the report as JSON.

Default limits are 50 MiB, 100,000 packet records and 10,000 flows per import. Invalid or over-limit captures fail as a unit. The application removes the temporary upload after processing. Importing the same file again creates another set of observations.

---

# ⚡ Real-Time Monitoring

Choose **Start monitoring** on the dashboard. **Local interface** lists adapters on the computer running the native backend. Select the authorized adapter, then choose **Start capture**. On Windows, the adapter needs a working Npcap driver and capture permissions.

The reader retains IP header metadata, aggregates it in three-second windows, and saves classified flow records under **Live capture**. A long-running connection may produce records in several windows. A full buffer increments the session's dropped-packet count. **Stop capture**, closing the monitoring tab or the 15-minute session limit ends collection.

Choose **Simulated traffic** and **Start demo** to exercise the same workflow using generated traffic metadata. The dashboard marks those observations as **Simulated demo**. This mode works without an adapter.

---

# 🖥️ SOC Dashboard

Use **Data source** and **Time range** to scope the dashboard. **Reported attack types** lists the alert categories in that view. Select one to open **Attack investigations** with those filters. Open an alert to see its time, source and destination endpoints, protocol, severity, threat score, detection method and recorded evidence. The triage status can be set to **New**, **Investigating**, **Resolved** or **False Positive**.

New records identify their origin as live capture, uploaded PCAP, manual input or simulation. Existing records from before source tracking remain available under **Legacy · source unknown**. Missing historical evidence appears as unavailable.

**System Settings** saves the automatic-alert switch and minimum threat score. The default is enabled at 20. Each newly analyzed, non-benign flow at or above that score generates an alert when the switch is enabled. **Network Traffic** also includes flows below the threshold and flows recorded while automatic alerts were disabled.

---

# 🛠️ Technology Stack

## Frontend

* React
* Vite
* Tailwind CSS
* Recharts
* Lucide React
* Axios

## Backend

* Python
* FastAPI
* Uvicorn
* Pydantic
* SQLAlchemy

## AI / ML

* Scikit-learn
* XGBoost
* Pandas
* NumPy
* Joblib

## Network

* Scapy
* PCAP
* PCAPNG

## Database

* SQLite

## Development

* Git
* GitHub
* VS Code / Antigravity IDE

---

# 📁 Project Structure

```text
ai-nids/
│
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── database.py
│   │   │
│   │   ├── models/
│   │   │   ├── alert.py
│   │   │   ├── prediction.py
│   │   │   └── traffic_flow.py
│   │   │
│   │   ├── schemas/
│   │   ├── api/
│   │   ├── services/
│   │   ├── ml/
│   │   ├── network/
│   │   └── utils/
│   │
│   ├── models/
│   ├── datasets/
│   └── requirements.txt
│
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── services/
│   │   ├── App.jsx
│   │   └── main.jsx
│   │
│   ├── package.json
│   └── vite.config.js
│
├── ml/
│   ├── training/
│   └── saved_models/
│
├── tests/
│
├── docs/
│   ├── architecture.md
│   ├── api.md
│   ├── ml-pipeline.md
│   └── project-report.md
│
├── README.md
├── .gitignore
└── docker-compose.yml
```

---

# 📊 Dataset

The starter trainer can generate 6,000 synthetic flows. To use an external labeled dataset, convert its fields, units and labels to the trainer's CSV schema. The schema is defined by `FEATURE_COLUMNS` in [the training script](ml/training/train.py).

---

# ⚙️ Installation

For the Windows setup below, use Python 3.11 or later and Node.js 24 with npm. Run both PowerShell terminals from the `ids-ai` project root. PCAP analysis uses uploaded files. Physical interface capture additionally requires Npcap on Windows.

---

# 🐍 Backend Setup

For a new checkout, create the Python environment and install dependencies once.

```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```

In the first terminal, launch the API on its local port.

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

The backend creates or upgrades its SQLite database on startup. The health response reports database and model status. [Check health](http://127.0.0.1:8001/api/health) · [Open API documentation](http://127.0.0.1:8001/docs)

---

# ⚛️ Frontend Setup

In the second terminal, install the locked packages on first use, then start Vite. The API URL must match the backend port. You can also save the URL in an untracked `frontend/.env` for future sessions.

```powershell
cd frontend
npm.cmd ci
$env:VITE_API_BASE_URL = 'http://127.0.0.1:8001/api'
npm.cmd run dev -- --host 127.0.0.1 --port 3000 --strictPort
```

[Open the dashboard](http://127.0.0.1:3000/)

---

# 🧠 ML Model Training

The checkout includes the six-feature Random Forest used by the manual form. The 24-feature flow classifier has a separate artifact created by the trainer below. The Models page lists the classifiers available to this installation. A missing or unreadable basic model leaves the recorded flow assessment available.

The API loads an existing model on startup. If the estimator is unavailable during inference, header rules can flag a high-rate TCP SYN burst with no observed acknowledgements. Rule-based detections show the rule as their method.

To train with your own labeled CSV, run the command below from the project root. Supply the actual file path. The trainer expects the 24 numeric feature columns plus a `label` column, with durations and inter-arrival times in seconds, sizes in bytes, rates per second and protocol as an IP protocol number.

```powershell
.\backend\.venv\Scripts\python.exe -m ml.training.train --dataset 'C:\data\labeled-flows.csv'
```

Omitting `--dataset` selects the generated demonstration data. Training replaces the saved model and metrics. Restart the backend to load the selected estimator. **ML Models** shows metadata from the loaded artifact. Older artifacts can display an unrecorded dataset name.

---

# ▶️ Running the Application

After the initial setup, use the backend and frontend launch commands above in their respective terminals. Open the dashboard and check the **Online** indicator. Stop a foreground server with Ctrl+C in its terminal. [Open the dashboard](http://127.0.0.1:3000/)

---

# 🔌 API Documentation

Use the project's endpoint guide for investigation filters, alert settings, capture reports and monitoring messages. The running service also exposes an interactive request schema. [API guide](docs/api.md) · [Local Swagger UI](http://127.0.0.1:8001/docs)

---

# 🗄️ Database

The project uses SQLite for development.

Docker Compose persists its database in the `traffic-data` volume. For an existing Compose installation that used `/app/nids.db`, stop the backend and back up that database **before recreating the container**. Restore it to `/app/data/nids.db` in the new volume before starting the upgraded backend. Native Windows installations continue to use the configured SQLite path.

Main tables:

## Alerts

Stores detected security events.

Fields include:

```text
ID
Timestamp
Source IP
Destination IP
Protocol
Source Port
Destination Port
Attack Type
Confidence
Threat Score
Severity
Status
```

## Predictions

Stores ML predictions.

```text
ID
Timestamp
Model
Prediction
Confidence
Threat Score
Features
```

## Traffic Flows

Stores flow statistics.

```text
ID
Timestamp
Source IP
Destination IP
Protocol
Duration
Packet Count
Byte Count
```

---

# 🧪 Testing

From the project root, run the backend regression suite and build the frontend.

```powershell
.\backend\.venv\Scripts\python.exe -m pytest -q tests
npm.cmd --prefix frontend test
npm.cmd --prefix frontend run lint
npm.cmd --prefix frontend run build
```

The monitoring tests exercise simulated and mocked adapters. Testing a physical adapter requires selecting it on the host where capture will run.

---

# 🔄 Example Workflow

## Step 1 — Start Application

Open the AI-NIDS dashboard.

```text
SYSTEM STATUS: ONLINE
```

---

## Step 2 — Upload PCAP

User uploads:

```text
network_capture.pcap
```

---

## Step 3 — Analyze

System processes:

```text
25,430 packets
1,842 flows
```

---

## Step 4 — ML Prediction

Example:

```text
Normal:
1,721

Suspicious:
121
```

---

## Step 5 — Attack Classification

Example:

```text
DDoS
Port Scan
Brute Force
```

---

## Step 6 — Threat Score

Example:

```text
DDoS
Confidence: 94.2%
Threat Score: 92
Severity: Critical
```

---

## Step 7 — Alert

The event is stored in the database.

```text
ALERT #1024

Type:
DDoS

Status:
New
```

---

## Step 8 — Dashboard

The analyst can view:

```text
Traffic
↓
Detection
↓
Alert
↓
Analytics
```

---

# 🔐 Security Considerations

The project follows a defensive security approach.

Security controls should include:

* File validation
* File-size limits
* Input validation
* Secure configuration
* Environment variables
* No secrets in source code
* Restricted CORS
* Safe error handling
* Logging
* Path traversal protection
* Authorized network monitoring

Sensitive credentials should never be stored directly inside the source code.

Use:

```text
.env
```

for local configuration.

Commit only:

```text
.env.example
```

to GitHub.

---

# ⚠️ Limitations

AI-NIDS has several limitations.

### 1. Dataset Dependency

Model performance depends heavily on the dataset used for training.

A model trained on one traffic environment may not perform identically in another environment.

### 2. False Positives

Normal unusual traffic can sometimes be classified as suspicious.

### 3. False Negatives

Some malicious traffic may not be detected.

### 4. Feature Compatibility

PCAP-derived features may not perfectly match features used by a particular public dataset.

### 5. Real-Time Performance

Real-time monitoring performance depends on:

* Hardware
* Network speed
* Packet volume
* Feature-extraction overhead
* Model complexity

### 6. Model Drift

Network behavior changes over time.

Therefore, models may require periodic evaluation and retraining.

---

# 🚀 Future Enhancements

Possible future improvements include:

## Advanced Deep Learning

Implement:

* CNN
* LSTM
* Transformer-based models
* Autoencoders

for additional anomaly-detection research.

## Federated Learning

Train models across multiple environments without directly centralizing raw traffic data.

## Cloud Deployment

Deploy the platform using:

* AWS
* Azure
* Google Cloud

## SIEM Integration

Integrate with security platforms and log-management systems.

## Advanced Alerting

Add:

* Email notifications
* Web notifications
* Security webhook integration

## Automated Incident Response

Add carefully controlled response workflows for authorized environments.

## Threat Intelligence

Integrate trusted threat-intelligence sources to enrich alerts.

## Model Monitoring

Track:

* Model drift
* Prediction distribution
* Confidence distribution
* False-positive rate

---

# 💼 Project Use Cases

AI-NIDS can be used as a foundation for:

### 🎓 Education

Cybersecurity and AI/ML learning.

### 🔬 Research

Intrusion-detection model experiments.

### 🧪 Cybersecurity Labs

Controlled network-security laboratories.

### 🏢 Security Operations

As a prototype dashboard for analyzing network-security events.

### 📊 Data Science

Network traffic classification and anomaly analysis.

---

# 📚 Learning Outcomes

By completing this project, the developer gains practical experience in:

### Artificial Intelligence

* Supervised learning
* Classification
* Model evaluation
* Feature importance
* Explainable AI

### Cybersecurity

* Network traffic analysis
* Intrusion detection
* Security alerts
* Threat scoring
* Defensive monitoring

### Data Science

* Data cleaning
* Feature engineering
* Exploratory analysis
* Dataset handling
* Visualization

### Software Development

* REST APIs
* React applications
* Database design
* Backend architecture
* Frontend/backend integration

### DevOps

* Virtual environments
* Dependency management
* Git
* Docker
* Application deployment

---

# 📈 Model Evaluation

The project should evaluate models using:

```text
Accuracy
Precision
Recall
F1 Score
Confusion Matrix
ROC-AUC
```

For imbalanced cybersecurity datasets, accuracy alone should not be treated as sufficient evidence of model quality.

Precision, recall, F1-score, class-wise results, and the confusion matrix should also be examined.

---

# 🧩 Design Philosophy

AI-NIDS follows these principles:

### 1. Explainability

The system should provide understandable information about predictions.

### 2. Modularity

ML, network processing, backend, frontend, and database components remain separated.

### 3. Reproducibility

Training and preprocessing should be reproducible.

### 4. Security

User input and uploaded files must be validated.

### 5. Transparency

The application must not fabricate model metrics or detection results.

### 6. Defensive Use

The project focuses on detecting and analyzing suspicious traffic rather than generating or executing attacks.

---

# 🏆 Final Project Summary

**AI-Powered Network Intrusion Detection System** combines:

```text
Artificial Intelligence
        +
Machine Learning
        +
Network Security
        +
Data Science
        +
Web Development
        +
Database
        +
Visualization
```

The complete system provides an end-to-end defensive workflow:

```text
Network Traffic
       ↓
Packet Analysis
       ↓
Feature Extraction
       ↓
Machine Learning
       ↓
Intrusion Detection
       ↓
Attack Classification
       ↓
Threat Score
       ↓
Security Alert
       ↓
Database
       ↓
SOC Dashboard
```

The project demonstrates how machine learning can be integrated into a cybersecurity workflow to assist with network traffic analysis and security-event visualization.

---

# 🛡️ Ethical Use

This project is intended for:

* Authorized networks
* Personal lab environments
* Educational purposes
* Cybersecurity research
* Defensive security testing

Only analyze network traffic that you are authorized to monitor.

Do not use the system to monitor, intercept, or analyze networks without appropriate permission.

---

# 👨‍💻 Author

## Rojith PJ

**B.Tech Artificial Intelligence & Data Science**

Final-Year Student

### Areas of Interest

* Artificial Intelligence
* Machine Learning
* Cybersecurity
* Data Science
* Full-Stack Development

---

# ⭐ Project Status

```text
AI-NIDS

✓ Frontend Architecture
✓ Backend Architecture
✓ ML Pipeline
✓ Network Analysis
✓ PCAP Analysis
✓ Threat Scoring
✓ Alert Management
✓ SOC Dashboard
✓ Database
✓ API
✓ Analytics
✓ Explainable AI
✓ Testing
✓ Documentation

Status: Active Development 🚀
```

---

# 📜 License

This project can be distributed under the MIT License unless a different license is specified by the project owner.

---

## 🛡️ AI-NIDS

**Turning network traffic into intelligent security insights.**
