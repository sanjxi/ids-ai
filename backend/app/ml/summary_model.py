from functools import lru_cache
import logging
import math

from app.ml.artifacts import ARTIFACT_ERRORS, load_verified
import pandas as pd

from app.config import settings


@lru_cache(maxsize=1)
def load_summary_model():
    path = settings.MODEL_DIR / "summary_model.joblib"
    manifest = settings.MODEL_DIR / "model_metrics.json"
    if not manifest.is_file():
        return None
    try:
        artifact = load_verified(path, manifest, "summary_model_sha256")
        fields = artifact["fields"]
        estimator = artifact["model"]
        metrics = artifact["evaluation"]
        basic_fields = {"flow_duration", "fwd_pkts_count", "bwd_pkts_count", "total_bytes", "destination_port", "protocol"}
        if (set(fields) != basic_fields or len(fields) != len(basic_fields)
                or estimator.n_features_in_ != len(fields)
                or not callable(getattr(estimator, "predict_proba", None))
                or len(estimator.classes_) < 2 or not 0 <= metrics["macro_f1"] <= 1
                or metrics["test_rows"] < 1 or not metrics["dataset"]):
            raise ValueError("Incomplete summary model")
        return artifact
    except ARTIFACT_ERRORS:
        logging.getLogger(__name__).exception("Unable to load summary model %s", path)
        return None


def predict_summary(flow):
    artifact = load_summary_model()
    if artifact is None:
        return None
    fields = artifact["fields"]
    model = artifact["model"]
    values = {**flow, "protocol": flow["protocol_num"]}
    frame = pd.DataFrame([[values[name] for name in fields]], columns=fields)
    try:
        probabilities = model.predict_proba(frame)[0]
    except (ValueError, TypeError, AttributeError, IndexError):
        logging.getLogger(__name__).exception("Basic model could not score this flow")
        return None
    if len(probabilities) != len(model.classes_) or not all(math.isfinite(p) and 0 <= p <= 1 for p in probabilities):
        return None
    best = probabilities.argmax()
    label = str(model.classes_[best])
    ordered = sorted(probabilities, reverse=True)
    reason = None
    if artifact["evaluation"]["dataset"] == "Synthetic flow profiles" and flow["protocol_num"] not in (1, 6, 17, 58):
        reason = "This IP protocol is outside the training profiles."
    elif ordered[0] < .5:
        reason = "No class received half of the model probability. Review the flow before assigning a label."
    elif len(ordered) > 1 and ordered[0] - ordered[1] < 0.15:
        reason = "The two highest class scores are within 15 percentage points."
    elif label == "Port Scan":
        reason = "A single connection does not establish a scan. Check for probes across destination ports."
    elif label == "Brute Force" and flow.get("failed_sign_ins", 0) < 5:
        reason = "The flow resembles repeated login activity. The supplied evidence does not reach the five failed sign-ins used by the corroboration rule."
    return {"prediction": label, "confidence": float(probabilities[best]), "review_reason": reason,
            "model": "Random Forest", **artifact["evaluation"]}
