import hashlib
import io
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml.training import prepare_cicids2018 as cic


def raw_row():
    row = dict.fromkeys(cic.FIELDS, 0)
    row.update({
        "Src Port": 80, "Dst Port": 50100, "Protocol": 6, "Init Fwd Win Byts": 4096,
        "Flow Duration": 1_500_000, "Flow IAT Max": 200_000, "Flow IAT Min": 5,
        "Tot Fwd Pkts": 5, "Tot Bwd Pkts": 2, "TotLen Fwd Pkts": 300,
        "TotLen Bwd Pkts": 150, "Fwd IAT Tot": 400_000, "Bwd IAT Tot": 100_000,
        "Label": "DDoS attacks-LOIC-HTTP",
    })
    return row


def test_cic2018_maps_microseconds_and_preserves_service_orientation():
    data = pd.DataFrame([raw_row(), {**raw_row(), "Protocol": 17, "Init Fwd Win Byts": -1}])
    mapped = cic.map_rows(data)
    assert mapped.shape == (2, 19)
    row = mapped.iloc[0]
    assert (row.flow_duration, row.gap_max, row.gap_min) == (1.5, .2, .000005)
    assert (row.service_port, row.service_span, row.client_span) == (80, .4, .1)
    assert (row.service_payload_bytes, row.client_pkts_count) == (300, 2)
    assert mapped.first_tcp_window.tolist() == [4096, 0]
    assert row.label == "DDoS"
    with pytest.raises(ValueError, match="Src Port"):
        cic.map_rows(data.drop(columns="Src Port"))
    with pytest.raises(ValueError, match="Unmapped"):
        cic.map_rows(data.assign(Label="unrecognized"))


def test_cic2018_no_fitting_and_only_supported_labels_count():
    class Model:
        classes_ = np.array([2, 1, 0])

        def predict_proba(self, data):
            assert len(data) == 2
            return np.array([[0, 1, 0], [1, 0, 0]])

    data = pd.DataFrame([raw_row(), raw_row(), {**raw_row(), "Label": "Benign"},
                         {**raw_row(), "Flow IAT Min": np.inf}, {**raw_row(), "Init Fwd Win Byts": -1}])
    labels = ["BENIGN", "DDoS", "DoS"]
    artifact = {
        "model": Model(), "model_name": "fixture", "feature_contract": "cic-payload-v2",
        "feature_names": list(cic.map_rows(data).drop(columns="label")),
        "idx_to_label": dict(enumerate(labels)), "labels": labels,
    }
    result = cic.evaluate(data, artifact)
    assert (result["duplicate_rows"], result["invalid_rows"], result["evaluated_rows"]) == (1, 2, 2)
    assert result["macro_f1"] == .5
    assert result["per_class"]["DoS"]["support"] == 0
    assert result["confusion_matrix"] == [[0, 0, 1], [0, 1, 0], [0, 0, 0]]


def test_cic2018_reproducible_download_and_hash_check(monkeypatch):
    chunks = [b"a\nb\nx", b"y\nc\nd"]

    def read_range(request, timeout):
        start, end = map(int, request.get_header("Range").split("=")[1].split("-"))
        result = io.BytesIO(chunks[start // 10])
        result.headers = {"Content-Range": f"bytes {start}-{end}/20", "ETag": cic.ETAG}
        return result

    expected = b"a\nb\nc\n"
    monkeypatch.setattr(cic, "urlopen", read_range)
    monkeypatch.setattr(cic, "SAMPLE_BLOCKS", 2)
    monkeypatch.setattr(cic, "SOURCE_SIZE", 20)
    monkeypatch.setattr(cic, "BLOCK_SIZE", 5)
    monkeypatch.setattr(cic, "SAMPLE_SHA256", hashlib.sha256(expected).hexdigest())
    assert cic.sample_bytes() == expected
    monkeypatch.setattr(cic, "SAMPLE_SHA256", "0" * 64)
    with pytest.raises(ValueError, match="verification"):
        cic.sample_bytes()


def test_cic2018_uses_frozen_policy_instead_of_raw_argmax():
    class Model:
        classes_ = np.array([0, 1])

        def predict_proba(self, data):
            return np.array([[.6, .4]])

    data = pd.DataFrame([raw_row()])
    labels = ["BENIGN", "DDoS"]
    result = cic.evaluate(data, {
        "model": Model(), "model_name": "fixture", "feature_contract": "cic-payload-v2",
        "feature_names": list(cic.map_rows(data).drop(columns="label")),
        "idx_to_label": dict(enumerate(labels)), "labels": labels,
        "calibration": {
            "method": "isotonic", "fit_partition": "validation", "column_labels": labels,
            "curves": dict.fromkeys(labels), "thresholds": {"BENIGN": .7, "DDoS": .3},
        },
    })
    assert result["calibrated"] and result["macro_f1"] == 1.0
