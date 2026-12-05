from fastapi import APIRouter
from app.ml.predictor import predictor
from app.ml.summary_model import load_summary_model

router = APIRouter()


@router.get("/models")
def get_models_info():
    meta = predictor.get_metadata()
    models = []
    if predictor.is_loaded:
        scores = meta.get("metrics") or {}
        models.append({
            "id": 1,
            "model_name": meta["model_name"],
            "dataset_name": meta.get("training_dataset") or "Unrecorded in this artifact",
            "labels": meta.get("labels", []),
            "trained_at": meta.get("trained_at"),
            "status": "Loaded",
            "purpose": "Full flow classifier",
            **{name: scores.get(name) for name in ("accuracy", "precision", "recall", "f1_score", "confusion_matrix")},
        })
    summary = load_summary_model()
    if summary is not None:
        evaluation = summary["evaluation"]
        models.append({"id": 2, "model_name": "Random Forest", "purpose": "Basic manual form",
                       "dataset_name": evaluation["dataset"], "labels": list(summary["model"].classes_),
                       "f1_score": evaluation["macro_f1"], "test_rows": evaluation["test_rows"],
                       **{name: evaluation.get(name) for name in ("accuracy", "precision", "recall", "confusion_matrix")}})
    return {"status": "Loaded" if predictor.is_loaded else "Using header rules",
            "active_model": meta["model_name"], "models": models}
