import os
import argparse
import json
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from datetime import datetime, timezone

from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, roc_auc_score
)

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent.parent
BACKEND_MODEL_DIR = BASE_DIR / "backend" / "models"
SAVED_MODEL_DIR = BASE_DIR / "ml" / "saved_models"

os.makedirs(BACKEND_MODEL_DIR, exist_ok=True)
os.makedirs(SAVED_MODEL_DIR, exist_ok=True)

# Dataset Attack Classes
ATTACK_CLASSES = [
    "BENIGN", "DoS", "DDoS", "Port Scan", "Brute Force",
    "Botnet", "Web Attack", "Infiltration", "Other"
]

FEATURE_COLUMNS = [
    "flow_duration", "fwd_pkts_count", "bwd_pkts_count", "total_bytes",
    "packet_rate", "bytes_per_sec", "avg_pkt_size", "min_pkt_size",
    "max_pkt_size", "std_pkt_size", "fwd_pkt_len_mean", "fwd_pkt_len_std",
    "bwd_pkt_len_mean", "bwd_pkt_len_std", "syn_flag_cnt", "ack_flag_cnt",
    "fin_flag_cnt", "rst_flag_cnt", "psh_flag_cnt", "source_port",
    "destination_port", "protocol", "flow_iat_mean", "flow_iat_std"
]

def generate_synthetic_dataset(num_samples: int = 5000) -> pd.DataFrame:
    """Generates synthetic dataset following CIC-IDS2017 distribution for initialization."""
    np.random.seed(42)
    records = []

    for _ in range(num_samples):
        # 60% BENIGN, 40% Attacks
        attack_roll = np.random.rand()
        if attack_roll < 0.60:
            label = "BENIGN"
            duration = np.random.exponential(1.5)
            fwd_pkts = np.random.randint(1, 20)
            bwd_pkts = np.random.randint(1, 20)
            pkt_size_avg = np.random.uniform(60, 500)
            syn_cnt = np.random.choice([0, 1], p=[0.7, 0.3])
            ack_cnt = np.random.choice([1, 2], p=[0.2, 0.8])
            rst_cnt = 0
            dest_port = int(np.random.choice([80, 443, 53, 22, np.random.randint(1024, 65535)]))
            proto = int(np.random.choice([6, 17], p=[0.8, 0.2]))
        elif attack_roll < 0.72:
            label = "DoS"
            duration = np.random.uniform(0.1, 10.0)
            fwd_pkts = np.random.randint(50, 500)
            bwd_pkts = np.random.randint(0, 10)
            pkt_size_avg = np.random.uniform(40, 120)
            syn_cnt = np.random.randint(10, 100)
            ack_cnt = 0
            rst_cnt = np.random.randint(0, 5)
            dest_port = int(np.random.choice([80, 443, 8080]))
            proto = 6
        elif attack_roll < 0.82:
            label = "DDoS"
            duration = np.random.uniform(0.05, 5.0)
            fwd_pkts = np.random.randint(100, 1000)
            bwd_pkts = np.random.randint(0, 5)
            pkt_size_avg = np.random.uniform(30, 80)
            syn_cnt = np.random.randint(50, 200)
            ack_cnt = 0
            rst_cnt = np.random.randint(0, 10)
            dest_port = int(np.random.choice([80, 443]))
            proto = 6
        elif attack_roll < 0.90:
            label = "Port Scan"
            duration = np.random.uniform(0.001, 0.5)
            fwd_pkts = np.random.randint(1, 3)
            bwd_pkts = np.random.randint(0, 1)
            pkt_size_avg = np.random.uniform(40, 64)
            syn_cnt = 1
            ack_cnt = 0
            rst_cnt = np.random.choice([0, 1])
            dest_port = int(np.random.randint(1, 1024))
            proto = 6
        elif attack_roll < 0.96:
            label = "Brute Force"
            duration = np.random.uniform(0.1, 2.0)
            fwd_pkts = np.random.randint(10, 50)
            bwd_pkts = np.random.randint(10, 50)
            pkt_size_avg = np.random.uniform(100, 300)
            syn_cnt = 1
            ack_cnt = np.random.randint(5, 20)
            rst_cnt = np.random.randint(0, 2)
            dest_port = int(np.random.choice([22, 21, 3389, 445]))
            proto = 6
        else:
            label = "Botnet"
            duration = np.random.uniform(1.0, 30.0)
            fwd_pkts = np.random.randint(20, 100)
            bwd_pkts = np.random.randint(20, 100)
            pkt_size_avg = np.random.uniform(200, 800)
            syn_cnt = np.random.randint(1, 5)
            ack_cnt = np.random.randint(10, 50)
            rst_cnt = np.random.randint(0, 3)
            dest_port = int(np.random.choice([6667, 8080, 443]))
            proto = 6

        total_bytes = int((fwd_pkts + bwd_pkts) * pkt_size_avg)
        pkt_rate = float((fwd_pkts + bwd_pkts) / max(0.001, duration))
        bytes_sec = float(total_bytes / max(0.001, duration))

        records.append({
            "flow_duration": duration,
            "fwd_pkts_count": fwd_pkts,
            "bwd_pkts_count": bwd_pkts,
            "total_bytes": total_bytes,
            "packet_rate": pkt_rate,
            "bytes_per_sec": bytes_sec,
            "avg_pkt_size": pkt_size_avg,
            "min_pkt_size": float(max(20, pkt_size_avg * 0.5)),
            "max_pkt_size": float(pkt_size_avg * 1.5),
            "std_pkt_size": float(pkt_size_avg * 0.2),
            "fwd_pkt_len_mean": float(pkt_size_avg),
            "fwd_pkt_len_std": float(pkt_size_avg * 0.15),
            "bwd_pkt_len_mean": float(pkt_size_avg * 0.9),
            "bwd_pkt_len_std": float(pkt_size_avg * 0.1),
            "syn_flag_cnt": syn_cnt,
            "ack_flag_cnt": ack_cnt,
            "fin_flag_cnt": int(np.random.choice([0, 1], p=[0.8, 0.2])),
            "rst_flag_cnt": rst_cnt,
            "psh_flag_cnt": int(np.random.choice([0, 1], p=[0.7, 0.3])),
            "source_port": int(np.random.randint(1024, 65535)),
            "destination_port": dest_port,
            "protocol": proto,
            "flow_iat_mean": float(duration / max(1, fwd_pkts + bwd_pkts)),
            "flow_iat_std": float(duration * 0.1),
            "label": label
        })

    return pd.DataFrame(records)

def stratified_partitions(y, seed):
    """Keep every observed class in each partition, including small classes."""
    rng = np.random.default_rng(seed)
    train, validation, test = [], [], []
    for label in sorted(y.unique()):
        positions = rng.permutation(np.flatnonzero(y.to_numpy() == label))
        if len(positions) < 3:
            raise ValueError(f"Class {label!r} needs at least three rows for training, validation and test.")
        holdout = max(1, round(len(positions) * 0.2))
        test.extend(positions[:holdout])
        validation.extend(positions[holdout:2 * holdout])
        train.extend(positions[2 * holdout:])
    return tuple(rng.permutation(part) for part in (train, validation, test))


def evaluate_model(model, features, truth):
    predictions = model.predict(features)
    classes = model.classes_
    auc = None
    if hasattr(model, "predict_proba") and len(np.unique(truth)) == len(classes):
        probabilities = model.predict_proba(features)
        if len(classes) == 2:
            auc = float(roc_auc_score(truth == classes[1], probabilities[:, 1]))
        elif len(classes) > 2:
            auc = float(roc_auc_score(truth, probabilities, labels=classes, multi_class="ovr"))
    return {
        "accuracy": float(accuracy_score(truth, predictions)),
        "precision": float(precision_score(truth, predictions, average="weighted", zero_division=0)),
        "recall": float(recall_score(truth, predictions, average="weighted", zero_division=0)),
        "f1_score": float(f1_score(truth, predictions, average="weighted", zero_division=0)),
        "roc_auc": auc,
        "confusion_matrix": confusion_matrix(truth, predictions, labels=classes).tolist(),
    }


def train_and_evaluate(dataset_path: str = None):
    print("=" * 60)
    print("AI-NIDS Model Training & Evaluation Pipeline")
    print("=" * 60)

    if dataset_path:
        print(f"Loading dataset from: {dataset_path}")
        df = pd.read_csv(dataset_path)
    else:
        print("No external dataset provided. Generating synthetic CIC-IDS2017 dataset...")
        df = generate_synthetic_dataset(num_samples=6000)

    print(f"Dataset Loaded. Total Records: {len(df)}")
    print("Class Distribution:")
    print(df["label"].value_counts())

    X = df[FEATURE_COLUMNS].apply(pd.to_numeric, errors="raise")
    if not np.isfinite(X.to_numpy(dtype=float)).all():
        raise ValueError("Every input feature must be finite.")
    y = df["label"].astype("string").str.strip()
    if y.isna().any() or (y == "").any() or y.nunique() < 2:
        raise ValueError("Training needs at least two classes and a nonempty label for each row.")

    # Label encoding
    labels = sorted(list(y.unique()))
    label_to_idx = {lbl: idx for idx, lbl in enumerate(labels)}
    idx_to_label = {idx: lbl for idx, lbl in enumerate(labels)}
    y_encoded = y.map(label_to_idx)

    seed = 42
    train, validation, test = stratified_partitions(y, seed)
    scaler = StandardScaler().fit(X.iloc[train])
    models = {
        "Random Forest": RandomForestClassifier(n_estimators=100, max_depth=15, random_state=seed),
        "XGBoost": XGBClassifier(n_estimators=100, max_depth=6, learning_rate=0.1,
                                 random_state=seed, eval_metric="logloss" if len(labels) == 2 else "mlogloss"),
        "Logistic Regression": LogisticRegression(max_iter=1000, random_state=seed),
    }
    validation_scores = {}
    for name, model in models.items():
        print(f"Training {name}...")
        train_x, validation_x = X.iloc[train], X.iloc[validation]
        if name == "Logistic Regression":
            train_x, validation_x = scaler.transform(train_x), scaler.transform(validation_x)
        model.fit(train_x, y_encoded.iloc[train])
        metrics = evaluate_model(model, validation_x, y_encoded.iloc[validation])
        validation_scores[name] = {**metrics, "model_name": name}
        print(f"[{name}] Validation weighted F1 = {metrics['f1_score']:.4f}")

    best_model_name = max(validation_scores, key=lambda name: validation_scores[name]["f1_score"])
    best_model = models[best_model_name]
    test_x = X.iloc[test]
    if best_model_name == "Logistic Regression":
        test_x = scaler.transform(test_x)
    test_metrics = evaluate_model(best_model, test_x, y_encoded.iloc[test])
    print(f"Selected {best_model_name}. Held-out test weighted F1 = {test_metrics['f1_score']:.4f}")
    evaluation = {
        "split_method": "Stratified random rows within each class",
        "random_seed": seed,
        "row_counts": {"training": len(train), "validation": len(validation), "test": len(test)},
        "selection_metric": "Validation weighted F1",
        "metrics_partition": "test",
        "all_models_partition": "validation",
    }
    print(f"Rows in each partition: {evaluation['row_counts']}")

    # Feature Importance (for Random Forest / XGBoost)
    feature_importances = []
    if hasattr(best_model, "feature_importances_"):
        fi_vals = best_model.feature_importances_
        for feat, val in zip(FEATURE_COLUMNS, fi_vals):
            feature_importances.append({"feature": feat, "importance": float(val)})
        feature_importances.sort(key=lambda x: x["importance"], reverse=True)

    # Save artifacts
    model_payload = {
        "model": best_model,
        "training_dataset": Path(dataset_path).name if dataset_path else "Synthetic demonstration flows",
        "scaler": scaler,
        "model_name": best_model_name,
        "feature_names": FEATURE_COLUMNS,
        "labels": labels,
        "label_to_idx": label_to_idx,
        "idx_to_label": idx_to_label,
        "metrics": test_metrics,
        "evaluation": evaluation,
        "feature_importances": feature_importances,
        "trained_at": datetime.now(timezone.utc).isoformat()
    }

    # Save to both target locations
    backend_path = BACKEND_MODEL_DIR / "nids_model.joblib"
    saved_path = SAVED_MODEL_DIR / "nids_model.joblib"

    joblib.dump(model_payload, backend_path)
    joblib.dump(model_payload, saved_path)

    print(f"Model saved successfully to:\n  - {backend_path}\n  - {saved_path}")

    # Also save metrics metadata json (excluding model objects)
    meta_path = BACKEND_MODEL_DIR / "model_metrics.json"
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump({
            "best_model": best_model_name,
            "training_dataset": model_payload["training_dataset"],
            "labels": labels,
            "evaluation": evaluation,
            "metrics": {"model_name": best_model_name, **test_metrics},
            "all_models": validation_scores,
            "feature_importances": feature_importances,
            "trained_at": model_payload["trained_at"],
        }, f, indent=2, allow_nan=False)

    return model_payload

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train on labeled network-flow features.")
    parser.add_argument("--dataset", help="CSV containing the project's 24 numeric features and a label column")
    train_and_evaluate(parser.parse_args().dataset)
