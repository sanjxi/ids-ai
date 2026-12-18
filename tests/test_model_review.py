import json
import os
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from sklearn.metrics import f1_score, precision_recall_fscore_support

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.config import settings
from app.ml import artifacts
from app.ml.predictor import NIDSPredictor
from app.network.flow_extractor import FlowExtractor
from app.services.risk_engine import RiskEngine

from ml.training import prepare_cicids, train


@pytest.mark.parametrize("label", ["UDP Flood", "ICMP Flood", "SYN burst"])
@pytest.mark.parametrize("port", [None, float("nan")])
def test_rule_severity_uses_full_base_risk(label, port):
    score, severity = RiskEngine.calculate_threat_score(
        label, 0, {"destination_port": port, "packet_rate": 3000}, detection_method="heuristic")
    assert score == RiskEngine.CATEGORY_BASE_RISK[label] + 10
    assert severity in {"High", "Critical"}


@pytest.mark.parametrize("client_port,server_port", [(53000, 443), (80, 8443)])
def test_reversed_first_packet_and_late_client_syn(client_port, server_port):
    flags = {"syn": 0, "ack": 1, "fin": 0, "rst": 0, "psh": 0}
    reply = dict(src_ip="192.0.2.2", dst_ip="192.0.2.1", src_port=server_port,
                 dst_port=client_port, protocol="TCP", protocol_num=6,
                 timestamp=100, length=200, flags=flags)
    syn = dict(reply, src_ip=reply["dst_ip"], dst_ip=reply["src_ip"], src_port=client_port,
               dst_port=server_port, timestamp=101, length=40, flags=dict(flags, syn=1, ack=0))
    flow, = FlowExtractor.extract_flows([reply, syn, dict(reply, timestamp=102)])
    assert (flow["source_ip"], flow["destination_port"]) == (syn["src_ip"], server_port)
    assert (flow["fwd_pkts_count"], flow["bwd_pkts_count"]) == (1, 2)
    assert (flow["fwd_pkt_len_mean"], flow["bwd_pkt_len_mean"]) == (40, 200)
    if server_port < client_port:
        partial, = FlowExtractor.extract_flows([reply])
        assert partial["source_port"] == client_port and partial["bwd_pkts_count"] == 1


def test_stratified_partitions_are_disjoint_and_exhaustive():
    y = pd.Series(["A"] * 3 + ["B"] * 13 + ["C"] * 81, index=range(100, 197))
    parts = train.stratified_partitions(y, seed=42)
    assert sorted(np.concatenate(parts)) == list(range(len(y)))
    assert all(set(y.iloc[part]) == set(y) for part in parts)


@pytest.fixture(scope="module")
def synthetic_predictor(tmp_path_factory):
    model_dir = tmp_path_factory.mktemp("synthetic")
    saved_dir = tmp_path_factory.mktemp("model_copy")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(train, "BACKEND_MODEL_DIR", model_dir)
        patch.setattr(train, "SAVED_MODEL_DIR", saved_dir)
        train.train_and_evaluate()
        patch.setattr(settings, "MODEL_DIR", model_dir)
        return NIDSPredictor()


def test_model_quality_gate(synthetic_predictor):
    # Independent generator seed. Exercise the selected estimator on all nine classes.
    data = train.generate_synthetic_dataset(1800, seed=177)
    payload = synthetic_predictor._model_data
    assert payload and set(payload["labels"]) == set(data.label) == set(train.ATTACK_CLASSES)
    x = data[train.FEATURE_COLUMNS]
    if payload["model_name"] == "Logistic Regression":
        x = payload["scaler"].transform(x)
    predictions = [payload["idx_to_label"][v] for v in payload["model"].predict(x)]
    assert f1_score(data.label, predictions, average="macro") >= .65


def test_long_benign_flow(synthetic_predictor):
    data = train.generate_synthetic_dataset(1500, seed=931)
    long = data.query("label == 'BENIGN' and ack_flag_cnt >= 200 and flow_duration > 5")
    assert len(long) >= 10
    results = [synthetic_predictor.classify(row) for row in long.to_dict("records")]
    assert all(r.model_loaded and not r.degraded for r in results)
    assert sum(r.prediction == "BENIGN" and r.severity == "Normal" for r in results) >= .75 * len(long)


@pytest.mark.parametrize("tampered", [False, True])
def test_missing_or_unverified_model_falls_back(tmp_path, monkeypatch, tampered):
    monkeypatch.setattr(settings, "MODEL_DIR", tmp_path)
    if tampered:
        (tmp_path / "nids_model.joblib").write_bytes(b"corrupt")
        (tmp_path / "model_metrics.json").write_text(json.dumps({"model_sha256": "0" * 64}))
    monkeypatch.setattr(artifacts.joblib, "load", lambda *args: pytest.fail("unverified deserialization"))
    detector = NIDSPredictor()
    result = detector.classify({"protocol": 17, "fwd_pkts_count": 3000, "packet_rate": 2000})
    assert not result.model_loaded and result.degraded and detector.degraded
    assert (result.prediction, result.severity) == ("UDP Flood", "Critical")


def test_cicids_mapping_and_group_isolation(tmp_path):
    raw = {k: 1 for k in [*prepare_cicids.COLUMNS, *prepare_cicids.BYTE_COLUMNS]}
    raw.update({"Source IP": "192.0.2.1", "Flow Duration": 2_000_000,
                "Flow IAT Mean": 500_000, "Flow IAT Std": 100_000, "Protocol": 17,
                " Label": "DoS Hulk", "Timestamp": "07/07/2017 11:02:03"})
    rows = [raw, dict(raw), dict(raw, **{"Flow Packets/s": np.inf}),
            dict(raw, **{"Total Fwd Packets": np.nan}),
            dict(raw, **{"Source Port": 2, "Source IP": "192.0.2.2"}),
            dict(raw, **{"Source Port": 3, "Timestamp": "07/07/2017 11:04:59"})]
    path = tmp_path / "flows.csv"
    pd.DataFrame(rows).to_csv(path, index=False)
    for split_by, count in [("source", 3), ("time", 2)]:
        flows = prepare_cicids.prepare([path], split_by=split_by)
        assert len(flows) == count
        row = flows.iloc[0]
        assert (row.flow_duration, row.total_bytes, row.flow_iat_mean, row.flow_iat_std) == (2, 2, .5, .1)
        assert (row.protocol, row.label) == (17, "DoS")
        group = flows if split_by == "time" else flows[flows.source_port.isin([1, 3])]
        assert group.split.nunique() == 1


def test_cicids_artifact_quality_when_dataset_available():
    # The benchmark is external. CI still trains and gates the synthetic model above.
    path = os.environ.get("CICIDS_EVALUATION_CSV")
    if not path:
        pytest.skip("Set CICIDS_EVALUATION_CSV to the prepared benchmark")
    detector = NIDSPredictor()
    assert detector.is_loaded
    artifact = detector._model_data
    test = pd.concat(chunk.loc[chunk.split == "test"] for chunk in pd.read_csv(path, chunksize=50000))
    assert len(test) == artifact["evaluation"]["row_counts"]["test"]
    x = (train.training_inputs(test)[0] if artifact.get("feature_contract") in {"cic-payload-v1", "cic-payload-v2"}
         else test[train.FEATURE_COLUMNS])
    if artifact["model_name"] == "Logistic Regression":
        x = artifact["scaler"].transform(x)
    if artifact.get("feature_contract") == "cic-payload-v2":
        from app.calibration import predict_calibrated
        model = artifact["model"]
        _, selected = predict_calibrated(artifact, model.predict_proba(x), x.flow_duration.to_numpy())
        predictions = [artifact["idx_to_label"][i] for i in model.classes_[selected]]
    else:
        predictions = [artifact["idx_to_label"][i] for i in artifact["model"].predict(x)]
    score = f1_score(test.label, predictions, labels=sorted(test.label.unique()), average="macro")
    assert score == pytest.approx(artifact["metrics"]["macro_f1"])
    assert score >= (.85 if artifact.get("feature_contract") == "cic-payload-v2" else .60)
    if artifact.get("feature_contract") in {"cic-payload-v1", "cic-payload-v2"}:
        quality = train.class_quality(test.label, predictions, train.ATTACK_CLASSES)
        assert quality == artifact["metrics"]["class_quality"]
        assert not quality["failed"], quality
    if artifact.get("feature_contract") == "cic-payload-v2":
        metrics = artifact["metrics"]
        assert train.capture_quality(metrics)["passed"]
        for mask, recorded in [(test.flow_duration <= 3, metrics["short_flow_web"]),
                               (test.flow_duration >= 0, metrics["per_class"]["Web Attack"])]:
            p, r, _, support = precision_recall_fscore_support(
                test.label[mask], np.asarray(predictions)[mask], labels=["Web Attack"], zero_division=0)
            assert recorded["precision"] == pytest.approx(p[0])
            assert recorded["recall"] == pytest.approx(r[0])
            assert recorded["support"] == support[0]
            assert support[0] >= 20 and min(p[0], r[0]) >= .50


def test_cic_training_and_capture_have_matching_features():
    from app.cic_features import cic_inputs
    from app.network.packet_parser import PacketParser
    from scapy.all import IP, TCP, Ether, Raw

    frames = [Ether()/IP(src="192.0.2.1", dst="192.0.2.2")/TCP(sport=50000, dport=80, flags="S"),
              Ether()/IP(src="192.0.2.2", dst="192.0.2.1")/TCP(sport=80, dport=50000, flags="A")/Raw(b"1234567")]
    headers = []
    for second, packet in enumerate(frames):
        captured = Ether(bytes(packet))
        captured.time = second + 1
        headers.append(PacketParser.parse_header(captured))
    flow, = FlowExtractor.extract_flows(headers)
    live = cic_inputs(dict(flow, protocol=flow["protocol_num"]))
    raw = {c: 0 for c in [*prepare_cicids.COLUMNS, *prepare_cicids.BYTE_COLUMNS]}
    raw.update({"Source IP": "192.0.2.1", "Label": "BENIGN", "Flow Duration": 1_000_000,
                "Total Fwd Packets": 1, "Total Backward Packets": 1, "Source Port": 50000,
                "Destination Port": 80, "Protocol": 6, "Total Length of Bwd Packets": 7,
                "Max Packet Length": 7})
    csv = prepare_cicids.map_rows(pd.DataFrame([raw])).assign(feature_contract="cic-payload-v1")
    trained, _ = train.training_inputs(csv)
    assert live == trained.iloc[0].to_dict()
    assert flow["total_bytes"] > live["payload_bytes"] == 7


def test_capture_v2_matches_reversed_cic_flow_and_sample_statistics(tmp_path):
    from app.cic_features import capture_inputs
    from app.network.packet_parser import PacketParser
    from scapy.all import IP, TCP, Raw

    client, server = "192.0.2.1", "192.0.2.2"
    packets = [
        IP(src=server, dst=client)/TCP(sport=80, dport=50100, flags="A", window=1520)/Raw(b"1234"),
        IP(src=client, dst=server)/TCP(sport=50100, dport=80, flags="A", window=1000)/Raw(b"123"),
        IP(src=server, dst=client)/TCP(sport=80, dport=50100, flags="A", window=1220)/Raw(b"12"),
    ]
    for packet, time in zip(packets, [10, 10.125, 10.5], strict=True):
        packet.time = time
    flow, = FlowExtractor.extract_flows(map(PacketParser.parse_header, packets))
    measured = capture_inputs(dict(flow, protocol=flow["protocol_num"]))
    raw = dict.fromkeys(prepare_cicids.measurement_columns(True), 0)
    raw.update({"Source IP": server, "Label": "BENIGN", "Protocol": 6, "Source Port": 80,
                "Destination Port": 50100, "Flow Duration": 500000, "Init_Win_bytes_forward": 1520,
                "Total Fwd Packets": 2, "Total Backward Packets": 1, "Total Length of Fwd Packets": 6,
                "Total Length of Bwd Packets": 3, "Fwd Packet Length Max": 4,
                "Fwd Packet Length Min": 2, "Fwd Packet Length Std": np.sqrt(2),
                "Bwd Packet Length Max": 3, "Bwd Packet Length Min": 3, "Fwd IAT Total": 500000,
                "Flow IAT Min": 125000, "Flow IAT Max": 375000})
    csv = tmp_path / "flows.csv"
    pd.DataFrame([raw]).to_csv(csv, index=False)
    prepared = prepare_cicids.prepare([csv], capture_v2=True)
    trained, contract = train.training_inputs(prepared)
    assert contract == "cic-payload-v2"
    assert {key: float(value) for key, value in measured.items()} == pytest.approx(trained.iloc[0].to_dict())


@pytest.mark.parametrize("field,bad", [("support", 19), ("precision", .49), ("recall", .49)])
def test_short_web_flows_must_pass_independently(field, bad):
    web = {"support": 50, "precision": .7, "recall": .8}
    metrics = {"macro_f1": .85, "class_quality": {"failed": []}, "per_class": {"Web Attack": web},
               "short_flow_web": {**web, "max_seconds": 3}}
    assert train.capture_quality(metrics)["passed"]
    metrics["short_flow_web"][field] = bad
    assert not train.capture_quality(metrics)["passed"]


def test_verified_model_with_failed_short_flow_scores_stays_inactive(tmp_path, monkeypatch):
    from app.model_store import publish_model
    from sklearn.dummy import DummyClassifier

    web = {"support": 50, "precision": .7, "recall": .8}
    metrics = {"macro_f1": .85, "class_quality": {"failed": []}, "per_class": {"Web Attack": web},
               "short_flow_web": {**web, "max_seconds": 3, "recall": 0}, "capture_quality": {"passed": True}}
    payload = {"model": DummyClassifier(), "feature_contract": "cic-payload-v2",
               "metrics": metrics, "evaluation": {"metrics_partition": "test"}}
    publish_model(payload, tmp_path / "nids_model.joblib", "model_sha256", {})
    monkeypatch.setattr(settings, "MODEL_DIR", tmp_path)
    detector = NIDSPredictor()
    assert detector.degraded and not detector.is_loaded


def test_class_quality_reports_zero_recall_and_missing_coverage():
    truth = ["BENIGN"] * 100 + ["Web Attack"] * 20
    q = train.class_quality(truth, ["BENIGN"] * len(truth), ["BENIGN", "Web Attack", "DDoS"])
    assert q["failed"] == ["Web Attack"]
    assert q["under_supported"] == ["DDoS"]


def test_legacy_cic_artifact_reports_incompatible_capture_inputs(monkeypatch):
    detector = NIDSPredictor()
    monkeypatch.setattr(detector, "_model_data", {
        "model": object(), "evaluation": {"split_method": "CIC-IDS2017 grouped by five-minute window"}})
    assert detector.is_loaded and detector.degraded
    assert detector.get_metadata()["capture_warning"]
    result = detector.classify({"protocol": 6, "flow_duration": 3, "ack_flag_cnt": 400})
    assert result.detection_method == "heuristic" and result.degraded


def test_candidate_report_cannot_replace_active_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(train, "BACKEND_MODEL_DIR", tmp_path)
    manifest = tmp_path / "model_metrics.json"
    manifest.write_text('{"known": true}')
    with pytest.raises(ValueError, match="separate JSON"):
        train.train_and_evaluate(report_path=manifest)
    assert json.loads(manifest.read_text()) == {"known": True}


def test_macro_f1_ignores_predicted_zero_support_class_but_retains_misses():
    class Estimator:
        classes_ = np.arange(3)

        def predict(self, x):
            return [0, 2, 1]

    metrics = train.evaluate_model(Estimator(), None, [0, 0, 1], ["A", "B", "C"])
    assert metrics["per_class"]["C"]["support"] == 0
    assert metrics["macro_f1"] == pytest.approx((2/3 + 1)/2)
    assert metrics["macro_f1_supported"] == metrics["macro_f1"]
    assert metrics["confusion_matrix"][0][2] == 1


def test_calibration_thresholds_and_curves_use_estimator_order():
    from app.calibration import predict_calibrated
    raw = np.asarray([[.9, .1, 0], [.8, .2, 0], [.1, .9, 0], [.3, .7, 0]])
    labels = ["B", "A", "C"]
    truth = np.array(["B", "B", "A", "A"])
    policy = train.fit_calibration(raw, truth, labels, [1] * len(raw), min_support=2)
    assert policy["support"] == {"B": 2, "A": 2, "C": 0}
    assert policy["curves"]["C"] is None
    probabilities, winner = predict_calibrated({"calibration": policy}, raw)
    assert np.allclose(probabilities.sum(axis=1), 1)
    assert winner.tolist() == [0, 0, 1, 1]
    assert probabilities[1, 0] == pytest.approx(1)
    curves = train.pr_curves(winner, probabilities, labels)
    assert not curves["C"]["precision"]
    assert len(curves["B"]["recall"]) == len(curves["B"]["thresholds"]) + 1
    assert json.dumps(curves, allow_nan=False)
    policy["thresholds"] = {"A": .1, "B": .9, "C": .5}
    _, winner = predict_calibrated({"calibration": policy}, [[.6, .4, 0]])
    assert winner.tolist() == [1]


def test_supported_macro_and_web_floors_are_inclusive():
    web = {"support": 20, "precision": .50, "recall": .50}
    scores = {"macro_f1": .85, "macro_f1_supported": .85, "class_quality": {"failed": []},
              "per_class": {"Web Attack": web}, "short_flow_web": {**web, "max_seconds": 3}}
    assert train.capture_quality(scores)["passed"]
    assert "macro-F1" in train.capture_quality({**scores, "macro_f1_supported": .849})["failed"]
    web["precision"] = .499
    assert train.capture_quality(scores)["failed"] == ["Web Attack"]
