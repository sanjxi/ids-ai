import hashlib
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import joblib
import pytest
from sklearn.dummy import DummyClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app import model_store
from app.config import settings
from app.ml import artifacts
from app.ml.predictor import NIDSPredictor


def pin_fixture(manifest):
    model_store.trust_path(manifest).write_text(hashlib.sha256(manifest.read_bytes()).hexdigest())


def test_corrupted_primary_recovers_from_verified_legacy_mirror(tmp_path, monkeypatch):
    models = tmp_path / "backend" / "models"
    models.mkdir(parents=True)
    monkeypatch.setattr(settings, "MODEL_DIR", models)
    mirror = tmp_path / "ml" / "saved_models" / "nids_model.joblib"
    mirror.parent.mkdir(parents=True)
    joblib.dump({"model": DummyClassifier(), "model_name": "mirror"}, mirror)
    digest = hashlib.sha256(mirror.read_bytes()).hexdigest()
    (models / "model_metrics.json").write_text(json.dumps({"model_sha256": digest}))
    pin_fixture(models / "model_metrics.json")
    (models / mirror.name).write_bytes(b"incomplete")

    detector = NIDSPredictor()
    assert detector.is_loaded and detector.get_metadata()["model_name"] == "mirror"
    mirror.write_bytes(b"also damaged")
    detector.reload()
    assert not detector.is_loaded and detector.degraded


@pytest.mark.parametrize("field", ["model_sha256", "summary_model_sha256"])
def test_interruption_before_activation_preserves_previous_model(tmp_path, monkeypatch, field):
    primary = tmp_path / "model.joblib"
    manifest = tmp_path / "model_metrics.json"
    # Start with a pre-version-store installation.
    joblib.dump("old", primary)
    digest = hashlib.sha256(primary.read_bytes()).hexdigest()
    manifest.write_text(json.dumps({field: digest}))
    pin_fixture(manifest)
    replace_bytes = model_store._replace_bytes

    def interrupt(path, data):
        if path == manifest:
            raise OSError("interrupted before activation")
        replace_bytes(path, data)

    with monkeypatch.context() as patch:
        patch.setattr(model_store, "_replace_bytes", interrupt)
        with pytest.raises(OSError, match="before activation"):
            model_store.publish_model("new", primary, field, {})
    assert artifacts.load_verified(primary, manifest, field) == "old"
    model_store.publish_model("new", primary, field, {})
    assert artifacts.load_verified(primary, manifest, field) == "new"


def test_concurrent_trainers_preserve_both_digests_and_metrics(tmp_path):
    manifest = tmp_path / "model_metrics.json"
    fields = ["model_sha256", "summary_model_sha256"]
    ready = Barrier(2)

    def publish(field):
        ready.wait(timeout=5)
        metadata = {"best_model": "chosen"} if field == "model_sha256" else {}
        model_store.publish_model(field, tmp_path / (field + ".joblib"), field, metadata)

    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(publish, fields))
    assert json.loads(manifest.read_text())["best_model"] == "chosen"
    for field in fields:
        assert artifacts.load_verified(tmp_path / (field + ".joblib"), manifest, field) == field


def test_replaced_manifest_and_artifact_cannot_authorize_each_other(tmp_path, monkeypatch):
    primary = tmp_path / "models" / "nids_model.joblib"
    manifest = primary.parent / "model_metrics.json"
    model_store.publish_model("good", primary, "model_sha256", {})
    assert model_store.trust_path(manifest).parent == tmp_path
    joblib.dump("substituted", primary)
    manifest.write_text(json.dumps({"model_sha256": hashlib.sha256(primary.read_bytes()).hexdigest()}))
    monkeypatch.setattr(joblib, "load", lambda *args: pytest.fail("Untrusted pickle was loaded"))
    with pytest.raises(ValueError, match="manifest"):
        artifacts.load_verified(primary, manifest, "model_sha256")
    with pytest.raises(ValueError, match="manifest"):
        model_store.publish_model("summary", primary.parent / "summary_model.joblib", "summary_model_sha256", {})
    model_store.trust_path(manifest).unlink()
    with pytest.raises(FileNotFoundError):
        artifacts.load_verified(primary, manifest, "model_sha256")
