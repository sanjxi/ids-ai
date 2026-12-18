# How a flow becomes an alert

1. The native backend parses packet headers from a selected local adapter or PCAP. The extractor joins both directions of a five-tuple and splits idle flows. A TCP SYN without ACK indicates the initiator when available. Port ordering provides a fallback.
2. Header rules check for flood patterns. Eligible measured flows go through the verified capture model in batches. Live TCP history can span updates. The current interval supplies the graph and CSV counts. Manual summaries follow a separate assessment path.
3. The predictor applies the saved calibration and class thresholds. TreeSHAP explains the raw class margin. The risk engine combines the detection with available traffic indicators. Rule results have no model probability.
4. The service stores flows individually in SQLite. Repeated detections can update an open alert within the configured rolling window. Each group keeps its first and last timestamps, count and peak-risk evidence. Investigation or resolution state is independent of traffic history.
5. The React client reads the authenticated [API](api.md) and local WebSocket. Alert status changes and successful deletes append an audit record in the same transaction. The health endpoint reports degraded inference separately from database availability.

Model input definitions live in [cic_features.py](../backend/app/cic_features.py). See the [training pipeline](ml-pipeline.md) for the distinction between transport payload lengths and wire sizes.
