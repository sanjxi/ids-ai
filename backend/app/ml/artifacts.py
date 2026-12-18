"""Verify trusted model manifests before deserializing local joblib files."""
import json
import pickle
import zlib
from io import BytesIO

import joblib

from app.model_store import trusted_manifest, verified_bytes

# Malformed pickles, unavailable estimator classes and incompatible model versions.
ARTIFACT_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, ImportError,
                   EOFError, IndexError, pickle.UnpicklingError, zlib.error)


def load_verified(path, manifest_path, field, mirrors=()):
    manifest = json.loads(trusted_manifest(manifest_path))
    return joblib.load(BytesIO(verified_bytes(path, manifest[field], mirrors)))
