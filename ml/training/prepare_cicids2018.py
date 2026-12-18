"""Map and evaluate a CSE-CIC-IDS2018 holdout without fitting on it."""
import argparse
import hashlib
import io
import json
from pathlib import Path
from urllib.request import Request, urlopen

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

from backend.app.calibration import predict_calibrated
from backend.app.cic_features import capture_inputs
from backend.app.model_store import verified_bytes

ROOT = Path(__file__).resolve().parents[2]


# This original CSV includes both ports, unlike the other daily ML exports.
SOURCE = ("https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/"
          "Processed%20Traffic%20Data%20for%20ML%20Algorithms/"
          "Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv")
SOURCE_SIZE = 4_054_925_350
ETAG = '"49075d3ee07bcd47e1aae3f059953799-242"'
SAMPLE_BLOCKS = 32
BLOCK_SIZE = 2**20
SAMPLE_SHA256 = "f135cb5632c9ff6ed15a073c6b7ed6fe978c06abbc49cbb456193bd2603e8699"
FIELDS = {
    "Src Port": "source_port", "Dst Port": "destination_port", "Protocol": "protocol",
    "Flow Duration": "flow_duration", "Flow IAT Max": "gap_max", "Flow IAT Min": "gap_min",
    "Init Fwd Win Byts": "first_tcp_window",
    "Tot Fwd Pkts": "fwd_pkts_count", "Tot Bwd Pkts": "bwd_pkts_count",
    "TotLen Fwd Pkts": "fwd_payload_bytes", "TotLen Bwd Pkts": "bwd_payload_bytes",
    "Fwd Pkt Len Max": "fwd_payload_max", "Bwd Pkt Len Max": "bwd_payload_max",
    "Fwd Pkt Len Min": "fwd_payload_min", "Bwd Pkt Len Min": "bwd_payload_min",
    "Fwd Pkt Len Std": "fwd_payload_std", "Bwd Pkt Len Std": "bwd_payload_std",
    "Fwd IAT Tot": "fwd_span", "Bwd IAT Tot": "bwd_span",
}
LABELS = {
    "benign": "BENIGN", "ddos attacks-loic-http": "DDoS",
    "ddos attack-loic-udp": "DDoS", "ddos attack-hoic": "DDoS",
    "bot": "Botnet", "infilteration": "Infiltration", "infiltration": "Infiltration",
    "ftp-bruteforce": "Brute Force", "ssh-bruteforce": "Brute Force",
    "brute force -web": "Web Attack", "brute force -xss": "Web Attack", "sql injection": "Web Attack",
    "dos attacks-goldeneye": "DoS", "dos attacks-slowloris": "DoS",
    "dos attacks-slowhttptest": "DoS", "dos attacks-hulk": "DoS",
}


def sample_bytes():
    """Read fixed, label-independent byte ranges. Keep complete CSV records only."""
    output = io.BytesIO()
    for block in range(SAMPLE_BLOCKS):
        start = block * SOURCE_SIZE // SAMPLE_BLOCKS
        end = start + BLOCK_SIZE - 1
        request = Request(SOURCE, headers={"Range": f"bytes={start}-{end}", "If-Match": ETAG})
        with urlopen(request, timeout=60) as response:
            expected = f"bytes {start}-{end}/{SOURCE_SIZE}"
            if response.headers.get("Content-Range") != expected or response.headers.get("ETag") != ETAG:
                raise ValueError("Unexpected CIC-IDS2018 source version or range")
            data = response.read(BLOCK_SIZE + 1)
        if len(data) != BLOCK_SIZE:
            raise ValueError("Incomplete CIC-IDS2018 range")
        if start:
            data = data.partition(b"\n")[2]
        output.write(data[:data.rfind(b"\n") + 1])
    sample = output.getvalue()
    if hashlib.sha256(sample).hexdigest() != SAMPLE_SHA256:
        raise ValueError("The CIC-IDS2018 sample failed verification")
    return sample


def map_rows(raw):
    """Keep the same 18 measurements as the CIC-IDS2017 capture model, plus truth."""
    raw = raw.rename(columns=lambda name: name.strip().lstrip("\ufeff").strip())
    missing = (set(FIELDS) | {"Label"}) - set(raw)
    if missing:
        raise ValueError(f"Missing CIC-IDS2018 columns: {sorted(missing)}")
    labels = raw["Label"].astype("string").str.strip().str.lower()
    unknown = set(labels.dropna()) - LABELS.keys() - {"", "label"}
    if unknown:
        raise ValueError(f"Unmapped CIC-IDS2018 labels: {sorted(unknown)}")
    numeric = raw[list(FIELDS)].rename(columns=FIELDS).apply(pd.to_numeric, errors="coerce")
    for name in ("flow_duration", "gap_max", "gap_min", "fwd_span", "bwd_span"):
        numeric[name] /= 1_000_000
    numeric.loc[numeric.protocol != 6, "first_tcp_window"] = 0
    valid = (numeric >= 0).all(axis=1) & np.isfinite(numeric).all(axis=1)
    valid &= numeric.protocol.le(255) & numeric.source_port.le(65535) & numeric.destination_port.le(65535)
    valid &= (numeric.fwd_pkts_count + numeric.bwd_pkts_count).gt(0) & labels.isin(LABELS)
    rows = numeric.loc[valid]
    inputs = pd.DataFrame(capture_inputs(rows), index=rows.index)
    inputs["label"] = labels.loc[valid].map(LABELS)
    return inputs.reset_index(drop=True)


def report(truth, predictions, classes):
    labels = sorted(set(classes) | set(truth) | set(predictions))
    precision, recall, f1, support = precision_recall_fscore_support(
        truth, predictions, labels=labels, zero_division=0)
    if not support.any():
        raise ValueError("No usable CIC-IDS2018 flows")
    return {
        "macro_f1": float(f1[support > 0].mean()),
        "per_class": {
            label: {"support": int(support[i]), "precision": float(precision[i]),
                    "recall": float(recall[i]), "f1": float(f1[i])}
            for i, label in enumerate(labels)
        },
        "label_order": labels,
        "confusion_matrix": confusion_matrix(truth, predictions, labels=labels).tolist(),
    }


def evaluate(raw, artifact):
    if artifact.get("feature_contract") != "cic-payload-v2":
        raise ValueError("CIC-IDS2018 evaluation requires cic-payload-v2")
    distinct = raw.drop_duplicates()
    inputs = map_rows(distinct)
    truth = inputs.pop("label")
    if inputs.empty or list(inputs) != list(artifact["feature_names"]):
        raise ValueError("Expected nonempty data in the model's fitted feature order")
    model = artifact["model"]
    _, columns = predict_calibrated(artifact, model.predict_proba(inputs), inputs.flow_duration.to_numpy())
    predictions = [artifact["idx_to_label"][model.classes_[i]] for i in columns]
    return {
        "raw_rows": len(raw), "duplicate_rows": len(raw) - len(distinct),
        "invalid_rows": len(distinct) - len(inputs), "evaluated_rows": len(inputs),
        "model": artifact["model_name"], "calibrated": "calibration" in artifact,
        **report(truth, predictions, artifact["labels"]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--sample", action="store_true", help="Fetch the fixed 32 MiB AWS sample in memory")
    source.add_argument("--csv", type=Path, help="Local labeled subset with both ports")
    parser.add_argument("--model", type=Path, default=ROOT / "backend/models/nids_model.joblib")
    parser.add_argument("--sha256", required=True, help="Expected model SHA-256 from a trusted source")
    args = parser.parse_args()
    artifact = joblib.load(io.BytesIO(verified_bytes(args.model, args.sha256, ())))
    data = sample_bytes() if args.sample else args.csv.read_bytes()
    raw = pd.read_csv(io.BytesIO(data), encoding="utf-8-sig", low_memory=False)
    metrics = evaluate(raw, artifact)
    metrics.update(model_sha256=args.sha256, data_sha256=hashlib.sha256(data).hexdigest())
    print(json.dumps(metrics, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
