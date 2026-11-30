from fastapi import APIRouter
from app.ml.predictor import predictor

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
            **{name: scores.get(name) for name in ("accuracy", "precision", "recall", "f1_score", "confusion_matrix")},
        })
    return {"status": "Loaded" if models else "Using header rules",
            "active_model": meta["model_name"], "models": models}
