"""TreeSHAP for the predicted class in the original XGBoost margin space."""
import logging

import numpy as np
import xgboost as xgb


logger = logging.getLogger(__name__)


def explain_batch(data, measurements, outputs):
    model = data["model"]
    if not hasattr(model, "get_booster"):
        return [None] * len(measurements)
    names = data["feature_names"]
    try:
        matrix = np.asarray([[row.get(key, 0) for key in names] for row in measurements], dtype=np.float32)
        booster = model.get_booster()
        raw = booster.predict(xgb.DMatrix(matrix, feature_names=names, nthread=1),
                              pred_contribs=True, strict_shape=True)
        columns = {value: i for i, value in enumerate(model.classes_)}
        explanations = []
        for i, (label, _) in enumerate(outputs):
            column = columns[label]
            if raw.shape[1] == 1:
                # A binary logistic booster returns the margin for class 1.
                values = raw[i, 0] * (1 if column == 1 else -1)
            else:
                values = raw[i, column]
            if len(values) != len(names) + 1 or not np.isfinite(values).all():
                raise ValueError("Invalid XGBoost contributions")
            explanations.append({
                "scale": "raw class margin", "base": float(values[-1]),
                "margin": float(values.sum(dtype=np.float64)),
                "contributions": {key: float(value) for key, value in zip(names, values[:-1], strict=True)},
            })
        return explanations
    except (xgb.core.XGBoostError, KeyError, TypeError, ValueError, IndexError):
        logger.exception("Unable to explain XGBoost predictions")
        return [None] * len(measurements)
