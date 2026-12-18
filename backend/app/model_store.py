"""Publish a model generation and verify its bytes before deserialization."""
import hashlib
import hmac
import json
import os
import re
import sqlite3
from contextlib import closing
from io import BytesIO
from pathlib import Path
from tempfile import mkstemp

import joblib


def trust_path(manifest):
    """Pin the manifest outside the separately mounted model directory."""
    directory = Path(manifest).parent.absolute()
    prefix = "" if directory.name == "models" else directory.name + "."
    return directory.parent / (prefix + "model_metrics.sha256")


def trusted_manifest(manifest):
    data = manifest.read_bytes()
    expected = trust_path(manifest).read_text(encoding="ascii").strip()
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected):
        raise ValueError("Model manifest differs from the trusted digest")
    return data


def _version_path(primary, digest):
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError(f"Invalid SHA-256 for {primary.name}")
    return primary.parent / "versions" / (digest + ".joblib")


def verified_bytes(primary, digest, mirrors):
    version = _version_path(primary, digest)
    for candidate in (version, primary, *mirrors):
        try:
            data = candidate.read_bytes()
        except OSError:
            continue
        if hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
            return data
    raise ValueError(f"No readable copy of {primary.name} matches its SHA-256")


def _replace_bytes(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = mkstemp(dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def publish_model(payload, primary, field, metadata, mirrors=()):
    """A manifest replacement activates bytes already present in the version store."""
    buf = BytesIO()
    joblib.dump(payload, buf)
    data = buf.getvalue()
    digest = hashlib.sha256(data).hexdigest()
    version = _version_path(primary, digest)
    version.parent.mkdir(parents=True, exist_ok=True)
    manifest = primary.parent / "model_metrics.json"
    # SQLite's process lock is released by the OS even if a trainer is interrupted.
    with closing(sqlite3.connect(version.parent / "publication.sqlite3", timeout=60)) as lock:
        lock.execute("BEGIN IMMEDIATE")
        previous_bytes = trusted_manifest(manifest) if manifest.exists() else None
        previous = json.loads(previous_bytes) if previous_bytes is not None else {}
        old_digest = previous.get(field)
        if old_digest and old_digest != digest:
            # Import a legacy fixed-name artifact before replacing its only copy.
            old_version = _version_path(primary, old_digest)
            if not old_version.is_file():
                try:
                    old_data = verified_bytes(primary, old_digest, mirrors)
                except ValueError:
                    pass  # A fresh publication can repair an already missing model.
                else:
                    _replace_bytes(old_version, old_data)
        _replace_bytes(version, data)
        if hashlib.sha256(version.read_bytes()).hexdigest() != digest:
            raise OSError("Staged model failed verification")
        manifest_bytes = json.dumps({**previous, **metadata, field: digest},
                                    indent=2, allow_nan=False).encode("utf-8")
        for path in (primary, *mirrors):
            _replace_bytes(path, data)
        _replace_bytes(manifest, manifest_bytes)
        try:
            _replace_bytes(trust_path(manifest), (hashlib.sha256(manifest_bytes).hexdigest() + "\n").encode())
        except OSError:
            # Keep the last trusted generation usable if the separate pin cannot be published.
            if previous_bytes is None:
                manifest.unlink(missing_ok=True)
            else:
                _replace_bytes(manifest, previous_bytes)
            raise
