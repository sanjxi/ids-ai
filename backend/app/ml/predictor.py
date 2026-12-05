import logging
from dataclasses import dataclass

import joblib
import numpy as np
import pandas as pd

from app.config import settings
from app.services.risk_engine import RiskEngine


logger = logging.getLogger(__name__)


def flood_pattern(features):
    forward = features.get("fwd_pkts_count", 0)
    reverse = features.get("bwd_pkts_count", 0)
    if forward >= 1000 and features.get("packet_rate", 0) >= 1000 and forward >= 10 * max(1, reverse):
        return {1: "ICMP Flood", 58: "ICMP Flood", 17: "UDP Flood", 6: "DoS"}.get(features.get("protocol"))
    return None


@dataclass
class Detection:
    prediction: str
    confidence: float
    threat_score: float
    severity: str
    detection_method: str
    model_used: str
    feature_importance: list


class NIDSPredictor:
    def __init__(self):
        self._model_data = None
        self.reload()

    def reload(self):
        candidates = (settings.MODEL_DIR / "nids_model.joblib",
                      settings.MODEL_DIR.parent.parent / "ml" / "saved_models" / "nids_model.joblib")
        self._model_data = None
        for path in candidates:
            if path.is_file():
                try:
                    payload = joblib.load(path)
                    if not isinstance(payload, dict) or "model" not in payload:
                        raise ValueError("Missing estimator")
                    self._model_data = payload
                    break
                except Exception:
                    logger.exception("Unable to load model artifact %s", path)

    @property
    def is_loaded(self):
        return self._model_data is not None

    def get_metadata(self):
        data = self._model_data
        if not data:
            return {"status": "Not Loaded", "model_name": "None", "metrics": None}
        return {
            "status": "Active", "model_name": data.get("model_name", type(data["model"]).__name__),
            "metrics": data.get("metrics", {}), "labels": data.get("labels", []),
            "feature_names": data.get("feature_names", settings.FEATURE_NAMES),
            "trained_at": data.get("trained_at", ""), "training_dataset": data.get("training_dataset")
        }

    def classify(self, features):
        flood = flood_pattern(features)
        if flood in {"UDP Flood", "ICMP Flood"}:
            score, severity = RiskEngine.calculate_threat_score(flood, 0, features)
            return Detection(flood, 0, score, severity, "heuristic", "Header rules", [])
        data = self._model_data
        if data:
            try:
                names = data.get("feature_names", settings.FEATURE_NAMES)
                inputs = pd.DataFrame([[float(features.get(name, 0)) for name in names]], columns=names)
                model = data["model"]
                name = data.get("model_name", type(model).__name__)
                # The trainer fits logistic regression on scaled data and tree models on raw data.
                if name == "Logistic Regression":
                    inputs = data["scaler"].transform(inputs)
                if hasattr(model, "predict_proba"):
                    probabilities = np.asarray(model.predict_proba(inputs)[0], dtype=float)
                    if not np.isfinite(probabilities).all() or np.any((probabilities < 0) | (probabilities > 1)):
                        raise ValueError("Invalid model probabilities")
                    column = int(probabilities.argmax())
                    raw_label = model.classes_[column]
                    confidence = float(probabilities[column])
                else:
                    raw_label = model.predict(inputs)[0]
                    confidence = 0.0
                labels = data.get("idx_to_label") or dict(enumerate(data.get("labels", [])))
                if raw_label in labels:
                    prediction = str(labels[raw_label])
                elif isinstance(raw_label, str):
                    prediction = raw_label
                else:
                    raise ValueError("Model class has no matching label")
                if prediction.strip().casefold() in {"benign", "normal", "normal traffic", "benign traffic"}:
                    prediction = "BENIGN"
                importance = [{
                    "feature": item["feature"], "value": float(features.get(item["feature"], 0)),
                    "importance": float(item["importance"]),
                    "description": "Global importance measured during model training."
                } for item in data.get("feature_importances", [])[:8]]
                score, severity = RiskEngine.calculate_threat_score(prediction, confidence, features)
                return Detection(prediction, confidence, score, severity, "model", name, importance)
            except Exception:
                logger.exception("Model inference unavailable, applying header rules")
        # A single flow cannot establish distributed activity, host scanning or failed logins.
        syn = int(features.get("syn_flag_cnt", 0))
        ack = int(features.get("ack_flag_cnt", 0))
        burst = (features.get("protocol") == 6 and features.get("flow_duration", 0) > 0 and
                 features.get("packet_rate", 0) > 300 and syn > 20 and ack == 0)
        prediction = "SYN burst" if burst else (flood or "BENIGN")
        score, severity = RiskEngine.calculate_threat_score(prediction, 0.0, features)
        return Detection(prediction, 0.0, score, severity, "heuristic", "Header rules", [])

    def predict_flow(self, features_dict):
        """Retain the original five-value interface for external callers."""
        result = self.classify(features_dict)
        return (result.prediction, result.confidence, result.threat_score,
                result.severity, result.feature_importance)


predictor = NIDSPredictor()
