"""Shared validation-fitted calibration and multiclass decision policy."""
import numpy as np


def predict_calibrated(artifact, raw_probabilities, flow_duration=None):
    """Return probabilities and winning column positions in estimator class order."""
    raw = np.asarray(raw_probabilities, dtype=float)
    if raw.ndim != 2 or not np.isfinite(raw).all() or np.any((raw < 0) | (raw > 1)):
        raise ValueError("Invalid model probabilities")
    if "calibration" not in artifact:
        return raw, raw.argmax(axis=1)
    policy = artifact["calibration"]
    if policy["method"] != "isotonic" or policy["fit_partition"] != "validation":
        raise ValueError("Invalid calibration policy")
    labels = policy["column_labels"]
    if len(labels) != raw.shape[1]:
        raise ValueError("Calibration columns disagree with model")
    calibrated = raw.copy()
    for i, label in enumerate(labels):
        curve = policy["curves"][label]
        if curve is not None:
            calibrated[:, i] = np.interp(raw[:, i], curve["x"], curve["y"])
    if not np.isfinite(calibrated).all() or np.any((calibrated < 0) | (calibrated > 1)):
        raise ValueError("Invalid isotonic probabilities")
    total = calibrated.sum(axis=1, keepdims=True)
    # One-vs-rest regressors may all output zero on an unseen combination.
    probabilities = np.divide(calibrated, total, out=raw.copy(), where=total > 0)
    thresholds = np.asarray([policy["thresholds"][label] for label in labels], dtype=float)
    if not np.isfinite(thresholds).all() or np.any((thresholds < 0) | (thresholds > 1)):
        raise ValueError("Invalid class thresholds")
    allowed = probabilities >= thresholds
    qualified = np.where(allowed, probabilities, -1)
    # Single-label classification. Resolve ties by model order and retain argmax
    # if no class reaches its separately learned threshold.
    columns = np.where(allowed.any(axis=1), qualified.argmax(axis=1), probabilities.argmax(axis=1))
    if "short_web_threshold" in policy:
        web = labels.index("Web Attack")
        threshold = policy["short_web_threshold"]
        if not 0 < threshold <= 1 or np.shape(flow_duration) != (len(raw),):
            raise ValueError("Invalid short-flow calibration inputs")
        # The shorter traffic slice is evaluated independently. Use the
        # validation operating point when detecting Web Attack in that slice.
        short = np.asarray(flow_duration) <= 3
        columns[short & (probabilities[:, web] >= threshold)] = web
        below = short & (probabilities[:, web] < threshold) & (columns == web)
        if below.any():
            alternatives = probabilities[below].copy()
            alternatives[:, web] = -1
            columns[below] = alternatives.argmax(axis=1)
    return probabilities, columns
