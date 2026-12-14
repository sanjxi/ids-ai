from fastapi import APIRouter
from app.ml.predictor import predictor
from app.ml.summary_model import load_summary_model

router = APIRouter()


@router.get("/models")
def get_models_info():
    meta = predictor.get_metadata()
    models = []
    status = "Using header rules"
    if predictor.is_loaded:
        status = "Degraded" if predictor.degraded else "Loaded"
        scores = meta.get("metrics") or {}
        models.append({
            "id": 1,
            "model_name": meta["model_name"],
            "dataset_name": meta.get("training_dataset") or "Unrecorded in this artifact",
            "labels": meta.get("labels", []),
            "matrix_labels": scores.get("label_order") or meta.get("labels", []),
            "macro_f1": scores.get("macro_f1"),
            "per_class": scores.get("per_class"),
            "test_rows": meta.get("test_rows"),
            "capture_quality": scores.get("capture_quality"),
            "short_flow_web": scores.get("short_flow_web"),
            "trained_at": meta.get("trained_at"),
            "status": status,
            "class_quality": scores.get("class_quality"),
            "purpose": "Full flow classifier",
            **{name: scores.get(name) for name in ("accuracy", "precision", "recall", "f1_score", "confusion_matrix")},
        })
    summary = load_summary_model()
    if summary is not None:
        evaluation = summary["evaluation"]
        models.append({"id": 2, "model_name": "Random Forest", "purpose": "Basic manual form",
                       "dataset_name": evaluation["dataset"], "labels": list(summary["model"].classes_),
                       "matrix_labels": list(summary["model"].classes_), "macro_f1": evaluation["macro_f1"],
                       "f1_score": evaluation["macro_f1"], "test_rows": evaluation["test_rows"],
                       **{name: evaluation.get(name) for name in ("accuracy", "precision", "recall", "confusion_matrix")}})
    return {"status": status,
            "active_model": meta["model_name"], "capture_warning": meta.get("capture_warning"), "models": models}
