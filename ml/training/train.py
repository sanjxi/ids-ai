import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_recall_fscore_support,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler
from sklearn.utils.class_weight import compute_sample_weight
from xgboost import XGBClassifier

# Project paths
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from backend.app.calibration import predict_calibrated
from backend.app.cic_features import capture_inputs, capture_quality, cic_inputs
from backend.app.model_store import publish_model

BASE_DIR = Path(__file__).resolve().parents[2]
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

# Median duration, forward packets, reverse/forward ratio, payload scale,
# ACK probability and typical service ports. All profiles share sampling laws.
SYNTHETIC_PROFILES = {
    "BENIGN": (8, 48, .85, 530, .85, [443, 80, 53]),
    "DoS": (.8, 380, .04, 95, .17, [80, 443]),
    "DDoS": (.5, 650, .025, 75, .10, [443, 80]),
    "Port Scan": (.15, 3, .20, 65, .16, []),
    "Brute Force": (2, 45, .32, 145, .66, [21, 22, 3389]),
    "Botnet": (18, 35, .48, 230, .72, [6667, 443, 8080]),
    "Web Attack": (2, 19, .72, 420, .81, [80, 443, 8080]),
    "Infiltration": (30, 140, .23, 780, .78, [445, 443, 139]),
    "Other": (5, 14, .41, 290, .56, [443, 53, 8080]),
}


def generate_synthetic_dataset(num_samples: int = 5000, seed: int = 42) -> pd.DataFrame:
    """Local demonstration traffic. Packet-length statistics come from sampled packets."""
    if num_samples < len(ATTACK_CLASSES):
        raise ValueError("Need at least one flow per class")
    rng = np.random.default_rng(seed)
    weights = [.40, .10, .10, .08, .08, .06, .07, .05, .06]
    labels = np.concatenate([ATTACK_CLASSES, rng.choice(
        ATTACK_CLASSES, num_samples - len(ATTACK_CLASSES), p=weights)])
    rng.shuffle(labels)
    records = []
    for label in labels:
        duration, count, ratio, size, ack, ports = SYNTHETIC_PROFILES[label]
        duration *= rng.lognormal(0, .95)
        forward = int(np.clip(round(count * rng.lognormal(0, 1.15)), 1, 5000))
        backward = int(min(5000, rng.poisson(forward * ratio * rng.lognormal(0, .6))))
        n = forward + backward
        proto = int(rng.choice([6, 17, 1], p=[.88, .10, .02]))
        service_ports = ports if ports and rng.random() < .78 else [80, 443, 53, 22, rng.integers(1, 65536)]
        dst = int(rng.choice(service_ports))
        src = int(rng.integers(1024, 65536))
        # Draw directional packet populations before measuring their statistics.
        def lengths(k, size=size):
            scale = size * rng.lognormal(0, .45)
            return np.clip(rng.lognormal(np.log(scale), rng.uniform(.25, 1.1), k), 40, 1514).astype(int)

        fwd, bwd = lengths(forward), lengths(backward)
        packets = np.concatenate([fwd, bwd])
        byte_count = int(packets.sum())
        syn_p = .28 if label in {"Port Scan", "DoS", "DDoS"} else .018
        flags = [rng.binomial(n, p) if proto == 6 else 0 for p in
                 (syn_p, rng.beta(ack * 12, (1 - ack) * 12), .015, .01, .13)]
        iat = duration / (n - 1) if n > 1 else 0.0
        records.append([duration if n > 1 else 0, forward, backward, byte_count,
                        n / duration if n > 1 else 0, byte_count / duration if n > 1 else 0,
                        packets.mean(), packets.min(), packets.max(), packets.std(),
                        fwd.mean(), fwd.std(), bwd.mean() if backward else 0,
                        bwd.std() if backward else 0, *flags, src if proto != 1 else 0,
                        dst if proto != 1 else 0, proto, iat, iat * rng.uniform(.2, 1.7) if n > 2 else 0, label])
    frame = pd.DataFrame(records, columns=[*FEATURE_COLUMNS, "label"])
    # Preserve one clean representative of each class for small sample requests.
    eligible = frame.index[frame.label.duplicated()]
    for idx in rng.choice(eligible, min(round(.02 * num_samples), len(eligible)), replace=False):
        frame.at[idx, "label"] = rng.choice([c for c in ATTACK_CLASSES if c != frame.at[idx, "label"]])
    return frame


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


def fit_calibration(raw, truth, column_labels, duration, min_support=20):
    """Learn one-vs-rest isotonic maps and F1 thresholds from validation scores only."""
    truth = np.asarray(truth)
    raw = np.asarray(raw, dtype=float)
    if raw.shape != (len(truth), len(column_labels)):
        raise ValueError("Calibration input dimensions disagree")
    policy = {"method": "isotonic", "fit_partition": "validation", "min_support": min_support,
              "column_labels": list(column_labels), "support": {}, "curves": {}, "thresholds": {},
              "threshold_metric": "one-vs-rest F1 on normalized validation probabilities"}
    for column, label in enumerate(column_labels):
        target = truth == label
        count = int(target.sum())
        policy["support"][label] = count
        # Avoid fitting a constant zero or overfitting one or two examples.
        policy["thresholds"][label] = .5
        policy["curves"][label] = None
        if min(count, len(target) - count) >= min_support:
            iso = IsotonicRegression(out_of_bounds="clip").fit(raw[:, column], target)
            policy["curves"][label] = {"x": iso.X_thresholds_.tolist(), "y": iso.y_thresholds_.tolist()}
    calibrated, _ = predict_calibrated({"calibration": policy}, raw)
    for column, label in enumerate(column_labels):
        if policy["curves"][label] is not None:
            precision, recall, thresholds = precision_recall_curve(truth == label, calibrated[:, column])
            f1 = 2 * precision * recall / np.maximum(precision + recall, 1e-15)
            policy["thresholds"][label] = float(thresholds[f1[:-1].argmax()])
            if label == "Web Attack":
                short = np.asarray(duration) <= 3
                target = truth[short] == label
                if min(target.sum(), (~target).sum()) >= min_support:
                    p, r, t = precision_recall_curve(target, calibrated[short, column])
                    f1 = 2 * p * r / np.maximum(p + r, 1e-15)
                    best = float(t[f1[:-1].argmax()])
                    if best > 0:
                        policy["short_web_threshold"] = best
    return policy


def pr_curves(truth, probabilities, labels, points=101):
    """Compact held-out one-vs-rest curves. The terminal point has no threshold."""
    result = {}
    for column, label in enumerate(labels):
        target = np.asarray(truth) == column
        if not target.any() or column >= probabilities.shape[1]:
            result[label] = {"support": int(target.sum()), "precision": [], "recall": [], "thresholds": []}
            continue
        p, r, t = precision_recall_curve(target, probabilities[:, column], drop_intermediate=True)
        keep = np.linspace(0, len(t)-1, min(points-1, len(t)), dtype=int)
        result[label] = {"support": int(target.sum()), "precision": p[keep].tolist() + [1.0],
                         "recall": r[keep].tolist() + [0.0], "thresholds": t[keep].tolist()}
    return result


def evaluate_model(model, features, truth, label_order, *, calibration=None, return_predictions=False):
    classes = model.classes_
    probabilities = None
    if hasattr(model, "predict_proba"):
        policy = {"calibration": calibration} if calibration else {}
        duration = features["flow_duration"].to_numpy() if calibration else None
        probabilities, columns = predict_calibrated(policy, model.predict_proba(features), duration)
        predictions = np.asarray(classes)[columns]
    else:
        predictions = model.predict(features)
    indices = np.arange(len(label_order))
    precision, recall, f1, support = precision_recall_fscore_support(
        truth, predictions, labels=indices, zero_division=0)
    auc = None
    if probabilities is not None and np.array_equal(np.unique(truth), classes):
        if len(classes) == 2:
            auc = float(roc_auc_score(truth == classes[1], probabilities[:, 1]))
        elif len(classes) > 2:
            auc = float(roc_auc_score(truth, probabilities, labels=classes, multi_class="ovr"))
    metrics = {
        "accuracy": float(accuracy_score(truth, predictions)),
        "precision": float(precision_score(truth, predictions, average="weighted", zero_division=0)),
        "recall": float(recall_score(truth, predictions, average="weighted", zero_division=0)),
        "f1_score": float(f1_score(truth, predictions, average="weighted", zero_division=0)),
        "macro_f1": float(f1[support > 0].mean()),
        "macro_f1_supported": float(f1[support > 0].mean()),
        **({"pr_curves": pr_curves(truth, probabilities, label_order)} if calibration else {}),
        "label_order": label_order,
        "per_class": {label: {"precision": float(precision[i]), "recall": float(recall[i]),
                              "f1": float(f1[i]), "support": int(support[i])}
                      for i, label in enumerate(label_order)},
        "roc_auc": auc,
        "confusion_matrix": confusion_matrix(truth, predictions, labels=indices).tolist(),
    }
    return (metrics, predictions) if return_predictions else metrics


def class_quality(truth, predictions, labels, min_support=20, recall_floor=.20):
    """Record missing coverage separately from measured regression failures."""
    _, recall, _, support = precision_recall_fscore_support(
        truth, predictions, labels=labels, zero_division=0)
    return {
        "min_support": min_support,
        "recall_floor": recall_floor,
        "under_supported": [str(label) for label, count in zip(labels, support, strict=True) if count < min_support],
        "failed": [str(label) for label, count, r in zip(labels, support, recall, strict=True)
                   if count >= min_support and r < recall_floor],
    }


def training_inputs(frame):
    # Recognize previously prepared CSVs as well as explicitly versioned exports.
    cic = "split_method" in frame and frame.split_method.str.startswith(
        "CIC-IDS2017 grouped by ", na=False).all()
    if "feature_contract" in frame and set(frame.feature_contract) == {"cic-payload-v2"}:
        return pd.DataFrame(capture_inputs(frame), index=frame.index), "cic-payload-v2"
    if "feature_contract" in frame:
        if set(frame.feature_contract) != {"cic-payload-v1"}:
            raise ValueError("Unsupported or mixed feature contract")
        cic = True
    if cic:
        # These CIC fields measure transport payload. Capture wire-byte totals
        # and CIC's historical TCP flag columns have different semantics.
        raw = frame[FEATURE_COLUMNS].apply(pd.to_numeric, errors="raise")
        inputs = cic_inputs(raw.assign(payload_bytes=raw.total_bytes, max_payload_bytes=raw.max_pkt_size))
        return pd.DataFrame(inputs, index=frame.index), "cic-payload-v1"
    return frame[FEATURE_COLUMNS].apply(pd.to_numeric, errors="raise"), "wire-v1"


def train_and_evaluate(dataset_path: str = None, report_path: Path = None):
    print("=" * 60)
    print("AI-NIDS Model Training & Evaluation Pipeline")
    print("=" * 60)

    if report_path is not None:
        report_path = Path(report_path)
        if report_path.suffix.lower() != ".json" or report_path.resolve() == (BACKEND_MODEL_DIR / "model_metrics.json").resolve():
            raise ValueError("Choose a separate JSON file for the evaluation report")
    if dataset_path:
        print(f"Loading dataset from: {dataset_path}")
        df = pd.read_csv(dataset_path)
    else:
        print("No external dataset provided. Generating synthetic demonstration flows...")
        df = generate_synthetic_dataset(num_samples=6000)

    print(f"Dataset Loaded. Total Records: {len(df)}")
    print("Class Distribution:")
    print(df["label"].value_counts())

    X, contract = training_inputs(df)
    if not np.isfinite(X.to_numpy(dtype=float)).all():
        raise ValueError("Every input feature must be finite.")
    y = df["label"].astype("string").str.strip()
    if y.isna().any() or (y == "").any() or y.nunique() < 2:
        raise ValueError("Training needs at least two classes and a nonempty label for each row.")

    seed = 42
    split_method = "Stratified random rows within each class"
    if contract == "cic-payload-v2" and "split" not in df:
        raise ValueError("Capture training requires prepared train, validation and test partitions")
    if "split" in df:
        names = ("train", "validation", "test")
        if set(df.split.dropna()) != set(names) or df.split.isna().any():
            raise ValueError("Prepared data needs train, validation and test partitions")
        train, validation, test = [np.flatnonzero(df.split == name) for name in names]
        split_method = "Provided partitions"
        if "split_method" in df and df.split_method.nunique() == 1:
            split_method = str(df.split_method.iloc[0])
    else:
        train, validation, test = stratified_partitions(y, seed)
    labels = sorted(y.iloc[train].unique())
    if len(labels) < 2:
        raise ValueError("Training partition must contain at least two classes")
    # Held-out-only classes count as misses and never enter the fitted label vocabulary.
    label_order = labels + sorted(set(y.unique()) - set(labels))
    label_to_idx = {label: i for i, label in enumerate(labels)}
    idx_to_label = dict(enumerate(labels))
    y_encoded = y.map({label: i for i, label in enumerate(label_order)})
    scaler = StandardScaler().fit(X.iloc[train])
    models = {
        "Random Forest": RandomForestClassifier(n_estimators=100, max_depth=15, n_jobs=4, random_state=seed),
        "XGBoost": XGBClassifier(n_estimators=100, max_depth=6, learning_rate=0.1,
                                 n_jobs=4, random_state=seed, eval_metric="logloss" if len(labels) == 2 else "mlogloss"),
        "Logistic Regression": LogisticRegression(max_iter=1000, random_state=seed),
    }
    if contract == "cic-payload-v1":
        models["Class-weighted XGBoost"] = XGBClassifier(**models["XGBoost"].get_params())
        models["Class-weighted Random Forest"] = RandomForestClassifier(
            n_estimators=100, max_depth=15, n_jobs=4, random_state=seed)
    if contract == "cic-payload-v2":
        # Evaluate on naturally sampled windows. Only training receives extra rare examples.
        models.pop("Logistic Regression")
        for bins, depth in ((2048, 6), (4096, 8)):
            models[f"XGBoost ({bins} bins)"] = XGBClassifier(
                n_estimators=100, max_depth=depth, max_bin=bins, learning_rate=.1, n_jobs=3,
                random_state=seed, eval_metric="mlogloss")
        models["Moderately weighted XGBoost"] = XGBClassifier(
            n_estimators=160, max_depth=8, learning_rate=.1, n_jobs=4, random_state=seed)
        models["Moderately weighted Random Forest"] = RandomForestClassifier(
            n_estimators=100, min_samples_leaf=2, n_jobs=4, random_state=seed)
    validation_scores = {}
    for name, model in models.items():
        print(f"Training {name}...")
        train_x, validation_x = X.iloc[train], X.iloc[validation]
        if name == "Logistic Regression":
            train_x, validation_x = scaler.transform(train_x), scaler.transform(validation_x)
        fit_options = {}
        if name.startswith("Class-weighted"):
            fit_options["sample_weight"] = compute_sample_weight("balanced", y_encoded.iloc[train])
        if name.startswith("Moderately weighted"):
            weights = np.sqrt(compute_sample_weight("balanced", y_encoded.iloc[train]))
            fit_options["sample_weight"] = weights / weights.mean()
        model.fit(train_x, y_encoded.iloc[train], **fit_options)
        metrics = evaluate_model(model, validation_x, y_encoded.iloc[validation], label_order)
        validation_scores[name] = {**metrics, "model_name": name}
        print(f"[{name}] Validation macro-F1 = {metrics['macro_f1']:.4f}")

    def selection_score(name):
        metrics = validation_scores[name]
        if contract == "cic-payload-v2":
            return (metrics["macro_f1"] + metrics["per_class"].get("Web Attack", {}).get("f1", 0)) / 2
        return metrics["macro_f1"]

    best_model_name = max(validation_scores, key=selection_score)
    best_model = models[best_model_name]
    test_x = X.iloc[test]
    if best_model_name == "Logistic Regression":
        test_x = scaler.transform(test_x)
    calibration = None
    if contract == "cic-payload-v2":
        calibration = fit_calibration(best_model.predict_proba(X.iloc[validation]),
                                      y.iloc[validation], labels, X.iloc[validation].flow_duration)
    test_metrics, predictions = evaluate_model(
        best_model, test_x, y_encoded.iloc[test], label_order, calibration=calibration, return_predictions=True)
    predicted_labels = [idx_to_label[i] for i in predictions]
    report_labels = ATTACK_CLASSES if contract.startswith("cic-payload-") else label_order
    test_metrics["class_quality"] = class_quality(y.iloc[test], predicted_labels, report_labels)
    if contract == "cic-payload-v2":
        short = df.iloc[test].flow_duration.to_numpy() <= 3
        short_truth = y.iloc[test][short]
        short_pred = np.asarray(predicted_labels)[short]
        precision, recall, _, support = precision_recall_fscore_support(
            short_truth, short_pred, labels=["Web Attack"], zero_division=0)
        test_metrics["short_flow_web"] = {"max_seconds": 3, "rows": int(short.sum()),
                                          "support": int(support[0]), "precision": float(precision[0]),
                                          "recall": float(recall[0])}
        test_metrics["capture_quality"] = capture_quality(test_metrics)
    print(f"Selected {best_model_name}. Held-out test macro-F1 = {test_metrics['macro_f1']:.4f}")
    evaluation = {
        "split_method": split_method,
        "random_seed": seed,
        "row_counts": {"training": len(train), "validation": len(validation), "test": len(test)},
        "selection_metric": ("Mean of validation macro-F1 and Web Attack F1" if contract == "cic-payload-v2" else "Validation macro-F1"),
        "metrics_partition": "test",
        "all_models_partition": "validation",
    }
    print(f"Rows in each partition: {evaluation['row_counts']}")

    # Feature Importance (for Random Forest / XGBoost)
    feature_importances = []
    if hasattr(best_model, "feature_importances_"):
        fi_vals = best_model.feature_importances_
        for feat, val in zip(X.columns, fi_vals, strict=True):
            feature_importances.append({"feature": feat, "importance": float(val)})
        feature_importances.sort(key=lambda x: x["importance"], reverse=True)

    # Save artifacts
    model_payload = {
        "model": best_model,
        **({"calibration": calibration} if calibration else {}),
        "training_dataset": Path(dataset_path).name if dataset_path else "Synthetic demonstration flows",
        "scaler": scaler,
        "model_name": best_model_name,
        "feature_names": list(X.columns),
        "feature_contract": contract,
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

    metadata = {
        "best_model": best_model_name,
        **({"calibration": calibration} if calibration else {}),
        "feature_contract": contract,
        "training_dataset": model_payload["training_dataset"],
        "labels": labels,
        "evaluation": evaluation,
        "metrics": {"model_name": best_model_name, **test_metrics},
        "all_models": validation_scores,
        "feature_importances": feature_importances,
        "trained_at": model_payload["trained_at"],
    }
    quality = test_metrics["class_quality"]
    if report_path:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(metadata, indent=2, allow_nan=False), encoding="utf-8")
    if contract == "cic-payload-v2" and not test_metrics["capture_quality"]["passed"]:
        raise ValueError(f"Capture model withheld: {test_metrics['capture_quality']}")
    if contract == "cic-payload-v1" and (test_metrics["macro_f1"] < .60 or quality["failed"]):
        raise ValueError(f"CIC model quality gate failed: macro-F1 {test_metrics['macro_f1']:.4f}, "
                         f"classes below recall floor: {quality['failed']}")
    publish_model(model_payload, backend_path, "model_sha256", metadata, mirrors=(saved_path,))
    print(f"Model saved successfully to:\n  - {backend_path}\n  - {saved_path}")

    return model_payload

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train on labeled network-flow features.")
    parser.add_argument("--dataset", help="CSV containing the project's 24 numeric features and a label column")
    parser.add_argument("--report", type=Path, help="Write evaluation results even if publication is rejected")
    args = parser.parse_args()
    train_and_evaluate(args.dataset, args.report)
