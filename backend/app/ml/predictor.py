import logging
from dataclasses import dataclass

import numpy as np
import pandas as pd
from app.calibration import predict_calibrated
from app.cic_features import capture_inputs, capture_quality, cic_inputs
from app.config import settings
from app.ml.artifacts import ARTIFACT_ERRORS, load_verified
from app.ml.contributions import explain_batch
from app.services.risk_engine import RiskEngine
from xgboost.core import XGBoostError

logger = logging.getLogger(__name__)
LOAD_ERRORS = (*ARTIFACT_ERRORS, XGBoostError)
INFERENCE_ERRORS = (KeyError, IndexError, TypeError, ValueError, AttributeError, OverflowError, XGBoostError)


def flood_pattern(features):
    forward = features.get("fwd_pkts_count", 0)
    reverse = features.get("bwd_pkts_count", 0)
    if forward < 10 * max(1, reverse):
        return None
    rate = features.get("packet_rate", 0)
    protocol = features.get("protocol")
    if protocol == 6:
        syn = features.get("syn_flag_cnt", 0)
        ack = features.get("ack_flag_cnt")
        if ack:
            return None
        if (ack == 0 and features.get("flow_duration", 0) > 0 and rate > 300
                and syn > 20 and syn * 2 > forward + reverse):
            return "SYN burst"
    if forward >= 1000 and rate >= 1000:
        return {1: "ICMP Flood", 58: "ICMP Flood", 17: "UDP Flood", 6: "DoS"}.get(protocol)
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
    model_loaded: bool
    degraded: bool
    shap: dict | None = None


class NIDSPredictor:
    def __init__(self):
        self._model_data = None
        self.reload()

    def reload(self):
        primary = settings.MODEL_DIR / "nids_model.joblib"
        mirror = settings.MODEL_DIR.parent.parent / "ml" / "saved_models" / primary.name
        manifest = settings.MODEL_DIR / "model_metrics.json"
        loaded = None
        if manifest.is_file():
            try:
                payload = load_verified(primary, manifest, "model_sha256", mirrors=(mirror,))
                if not isinstance(payload, dict) or not callable(getattr(payload.get("model"), "predict", None)):
                    raise ValueError("Missing estimator")
                contract = payload.get("feature_contract")
                if contract not in (None, "wire-v1", "cic-payload-v1", "cic-payload-v2"):
                    raise ValueError("Unsupported capture feature contract")
                if contract == "cic-payload-v2":
                    if list(payload["feature_names"]) != settings.FEATURE_NAMES:
                        raise ValueError("Capture model feature order does not match cic-payload-v2")
                    scores = payload["metrics"]
                    if (payload["evaluation"]["metrics_partition"] != "test"
                            or not scores["capture_quality"]["passed"] or not capture_quality(scores)["passed"]):
                        raise ValueError("Capture model failed its held-out quality checks")
                loaded = payload
            except LOAD_ERRORS:
                logger.warning("Unable to load a verified full-flow model", exc_info=True)
        self._model_data = loaded
        self._inference_failed = False

    @property
    def is_loaded(self):
        return self._model_data is not None

    @property
    def incompatible_capture_model(self):
        data = self._model_data or {}
        return ("feature_contract" not in data and
                data.get("evaluation", {}).get("split_method", "").startswith("CIC-IDS2017 grouped by "))

    @property
    def degraded(self):
        return not self.is_loaded or self._inference_failed or self.incompatible_capture_model

    def get_metadata(self):
        data = self._model_data
        if not data:
            return {"status": "Not Loaded", "model_name": "None", "metrics": None}
        return {
            "capture_warning": ("Legacy CIC model uses different packet measurements. "
                                "Capture uses header rules until a compatible model is installed."
                                if self.incompatible_capture_model else None),
            "status": "Degraded" if self.degraded else "Active", "model_name": data.get("model_name", type(data["model"]).__name__),
            "metrics": data.get("metrics", {}), "labels": data.get("labels", []),
            "test_rows": data.get("evaluation", {}).get("row_counts", {}).get("test"),
            "feature_contract": data.get("feature_contract"),
            "feature_names": data.get("feature_names", settings.WIRE_FEATURE_NAMES),
            "trained_at": data.get("trained_at", ""), "training_dataset": data.get("training_dataset")
        }

    def model_inputs(self, features):
        if self.incompatible_capture_model:
            return {}
        contract = (self._model_data or {}).get("feature_contract")
        if contract in ("cic-payload-v1", "cic-payload-v2"):
            try:
                if contract == "cic-payload-v2":
                    context = features.get("capture_context")
                    if context:
                        return capture_inputs({**context, "protocol": context["protocol_num"]})
                    return capture_inputs(features)
                return cic_inputs(features)
            except KeyError:
                # Basic/manual measurements do not imply transport payload lengths.
                return {}
        return features

    def _rule_result(self, features, flood):
        prediction = flood or "BENIGN"
        score, severity = RiskEngine.calculate_threat_score(prediction, 0.0, features, detection_method="heuristic")
        return Detection(prediction, 0.0, score, severity, "heuristic", "Header rules", [], self.is_loaded, self.degraded)

    @staticmethod
    def _infer(data, measurements):
        """Build one ordered feature matrix for the measured rows in a capture batch."""
        names = data.get("feature_names", settings.WIRE_FEATURE_NAMES)
        if data.get("feature_contract") == "cic-payload-v2":
            expected = set(names)
            if any(row.keys() != expected for row in measurements):
                raise ValueError("Capture features disagree with the fitted model")
        inputs = pd.DataFrame([[float(row.get(key, 0)) for key in names] for row in measurements], columns=names)
        model = data["model"]
        if data.get("model_name") == "Logistic Regression":
            inputs = data["scaler"].transform(inputs)
        if not hasattr(model, "predict_proba"):
            labels = model.predict(inputs)
            if len(labels) != len(measurements):
                raise ValueError("Unexpected prediction count")
            return [(label, 0.0) for label in labels]
        probabilities = np.asarray(model.predict_proba(inputs), dtype=float)
        if probabilities.shape != (len(measurements), len(model.classes_)):
            raise ValueError("Unexpected probability matrix shape")
        duration = inputs["flow_duration"].to_numpy() if "calibration" in data else None
        probabilities, columns = predict_calibrated(data, probabilities, duration)
        return [(model.classes_[col], float(row[col])) for row, col in zip(probabilities, columns, strict=True)]

    @staticmethod
    def _model_result(data, features, measured, raw_label, confidence, include_importance):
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
            "feature": item["feature"], "value": float(measured.get(item["feature"], 0)),
            "importance": float(item["importance"]),
            "description": "Global importance measured during model training."
        } for item in data.get("feature_importances", [])[:8]] if include_importance else []
        score, severity = RiskEngine.calculate_threat_score(prediction, confidence, features)
        name = data.get("model_name", type(data["model"]).__name__)
        return Detection(prediction, confidence, score, severity, "model", name, importance, True, False)

    def classify_batch(self, rows, *, include_importance=True):
        """Keep rule matches in place and run one estimator call for the remaining flows."""
        data = self._model_data
        results = [None] * len(rows)
        indices, measurements = [], []
        for index, features in enumerate(rows):
            flood = flood_pattern(features)
            if flood in {"UDP Flood", "ICMP Flood", "SYN burst"}:
                results[index] = self._rule_result(features, flood)
                continue
            measured = self.model_inputs(features) if data else None
            if not measured:
                results[index] = self._rule_result(features, flood)
                continue
            indices.append(index)
            measurements.append(measured)
        if indices:
            try:
                outputs = self._infer(data, measurements)
                explanations = explain_batch(data, measurements, outputs)
                for index, measured, output, shap in zip(indices, measurements, outputs, explanations, strict=True):
                    results[index] = self._model_result(data, rows[index], measured, *output, include_importance)
                    results[index].shap = shap
                self._inference_failed = False
            except INFERENCE_ERRORS:
                if len(indices) > 1:
                    # Isolate an invalid row so it cannot suppress valid predictions alongside it.
                    for index in indices:
                        results[index] = self.classify_batch([rows[index]], include_importance=include_importance)[0]
                    self._inference_failed = any(results[i].degraded for i in indices)
                else:
                    self._inference_failed = True
                    logger.exception("Model inference unavailable, applying header rules")
                    index = indices[0]
                    results[index] = self._rule_result(rows[index], flood_pattern(rows[index]))
        return results

    def classify(self, features):
        return self.classify_batch([features])[0]

    def predict_flow(self, features_dict):
        """Retain the original five-value interface for external callers."""
        result = self.classify(features_dict)
        return (result.prediction, result.confidence, result.threat_score,
                result.severity, result.feature_importance)


predictor = NIDSPredictor()
