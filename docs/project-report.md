# AI-Powered Network Intrusion Detection System

AI-NIDS combines passive capture, offline packet analysis and manual flow review. FastAPI, SQLite and React support authenticated triage. The capture classifier uses XGBoost with validation-fitted isotonic calibration. Header rules provide a fallback.

The selected classifier reached 0.9449 macro-F1 on eight supported classes in the CIC-IDS2017 test partition. DDoS had no test support there. On a separate two-label sample from CSE-CIC-IDS2018, macro-F1 reached 0.9086. More benign rows were flagged than with the earlier classifier. Neither result establishes performance on a particular local network.

See the [per-class results and limitations](../README.md#results), [transfer evaluation](evaluation.md) and [architecture](architecture.md).
