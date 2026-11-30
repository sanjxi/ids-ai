from functools import lru_cache

import joblib
import pandas as pd

from app.config import settings


@lru_cache(maxsize=1)
def load_summary_model():
    path = settings.MODEL_DIR / "summary_model.joblib"
    return joblib.load(path) if path.is_file() else None


def predict_summary(flow):
    artifact = load_summary_model()
    if artifact is None:
        return None
    fields = artifact["fields"]
    model = artifact["model"]
    values = {**flow, "protocol": flow["protocol_num"]}
    frame = pd.DataFrame([[values[name] for name in fields]], columns=fields)
    probabilities = model.predict_proba(frame)[0]
    best = probabilities.argmax()
    return {"prediction": str(model.classes_[best]), "confidence": float(probabilities[best]),
            "model": "Random Forest", **artifact["evaluation"]}
