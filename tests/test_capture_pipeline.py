import io
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException, UploadFile
from pydantic import ValidationError
from scapy.all import ARP, IP, TCP, UDP, Ether, IPv6, PcapNgWriter, wrpcap
from scapy.layers.inet6 import IPv6ExtHdrDestOpt
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.api.analyze_pcap import analyze_pcap_file
from app.api.predict import predict_single_flow
from app.config import settings
from app.database import Base
from app.ml.predictor import predictor
from app.models import Alert, Prediction, TrafficFlow
from app.network.flow_extractor import FlowExtractor
from app.network.packet_parser import PacketParser
from app.network.pcap_analyzer import PCAPAnalyzer
from app.schemas.prediction import PredictionRequest
from app.services.alert_policy import AlertPolicy


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def packets():
    ethernet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    client, server = "192.0.2.1", "192.0.2.2"
    items = [
        ethernet / ARP(psrc=client, pdst=server),
        ethernet / IP(src=client, dst=server) / UDP(sport=49154, dport=53),
        ethernet / IP(src=server, dst=client) / UDP(sport=53, dport=49154),
        ethernet / IPv6(src="2001:db8::1", dst="2001:db8::2") / IPv6ExtHdrDestOpt() / UDP(sport=7, dport=9)
    ]
    for idx, packet in enumerate(items):
        packet.time = 1000 + idx
    return items


@pytest.mark.parametrize("suffix", [".pcap", ".pcapng"])
def test_capture_protocols_and_observation_times(db, tmp_path, monkeypatch, suffix):
    path = tmp_path / ("sample" + suffix)
    items = packets()
    if suffix == ".pcap":
        wrpcap(str(path), items)
    else:
        with PcapNgWriter(str(path)) as writer:
            writer.write(items)
    monkeypatch.setattr(predictor, "_model_data", None)
    report = PCAPAnalyzer.process_file(db, path, path.name)
    assert (report["total_packets"], report["analyzed_packets"], report["skipped_packets"]) == (4, 3, 1)
    assert (report["total_flows"], report["normal_flows"], report["alerts_generated"]) == (2, 2, 0)
    assert report["protocol_distribution"] == {"UDP": 2}
    flows = db.query(TrafficFlow).order_by(TrafficFlow.id).all()
    assert [(f.packet_count, f.duration, f.source) for f in flows] == [(2, 1, "pcap"), (1, 0, "pcap")]
    assert flows[0].timestamp == datetime.fromtimestamp(1001, timezone.utc).replace(tzinfo=None)
    assert flows[1].source_ip == "2001:db8::2" and flows[1].destination_port == 7
    assert report["flows"][1]["detection_method"] == "heuristic"


def test_unidirectional_stats_and_idle_split():
    header = PacketParser.parse_header(packets()[1])
    first, later = FlowExtractor.extract_flows([header, {**header, "timestamp": header["timestamp"] + 200}])
    for flow in (first, later):
        assert flow["fwd_pkts_count"] == 1 and flow["bwd_pkts_count"] == 0
        assert flow["avg_pkt_size"] == flow["min_pkt_size"] == header["length"]
        assert flow["flow_duration"] == flow["packet_rate"] == flow["bytes_per_sec"] == 0


def test_live_tcp_history_preserves_window_counts_and_resets_at_close(db, monkeypatch):
    from app.cic_features import capture_inputs
    from app.network.flow_extractor import LiveFlowHistory
    from sklearn.dummy import DummyClassifier

    def packet(ts, flags, reverse=False):
        a, b = ("192.0.2.1", 50100), ("192.0.2.2", 80)
        if reverse:
            a, b = b, a
        pkt = IP(src=a[0], dst=b[0])/TCP(sport=a[1], dport=b[1], flags=flags, window=4096)
        pkt.time = ts
        return PacketParser.parse_header(pkt)

    history = LiveFlowHistory()
    first, = FlowExtractor.extract_flows([packet(100, "S")], history=history)
    last, = FlowExtractor.extract_flows([packet(105, "FA", True)], history=history)
    assert "capture_context" not in first
    assert last["capture_context"]["flow_duration"] == 5
    assert last["flow_duration"] == 0
    fields = list(capture_inputs(dict(first, protocol=6)))
    model = DummyClassifier(strategy="constant", constant=0).fit([[0] * len(fields)], [0])
    monkeypatch.setattr(predictor, "_model_data", {
        "feature_contract": "cic-payload-v2", "feature_names": fields,
        "model": model, "idx_to_label": {0: "BENIGN"}})
    assert predictor.model_inputs(last)["flow_duration"] == 5
    events = [PCAPAnalyzer.record_flow(db, flow, "live") for flow in (first, last)]
    db.commit()
    assert [event["detection_method"] for event in events] == ["model", "model"]
    assert sum(row.packet_count for row in db.query(TrafficFlow)) == 2
    for timestamp, flags in [(106, "A"), (107, "S"), (129, "A")]:
        fresh, = FlowExtractor.extract_flows([packet(timestamp, flags)], history=history)
        assert "capture_context" not in fresh


def test_live_activity_and_training_export(db):
    import csv

    from app.api.traffic import live_timeline, live_training_export
    header = PacketParser.parse_header(packets()[1])
    header["timestamp"] = datetime.now(timezone.utc).timestamp()
    flow = FlowExtractor.extract_flows([header])[0]
    for source in ("live", "demo"):
        PCAPAnalyzer.record_flow(db, flow, source)
    db.commit()
    timeline = live_timeline(db)
    assert len(timeline) == 15
    assert sum(p["flows"] for p in timeline) == sum(p["packets"] for p in timeline) == 1
    assert sum(p["bytes"] for p in timeline) == flow["total_bytes"]
    rows = list(csv.DictReader(io.StringIO(live_training_export(db).body.decode())))
    assert len(rows) == 1 and rows[0]["label"] == ""
    assert set(settings.FEATURE_NAMES).issubset(rows[0])
    assert all(rows[0][key] != "" for key in settings.FEATURE_NAMES)
    assert list(rows[0])[1:19] == settings.FEATURE_NAMES
    assert rows[0]["protocol"] == "17" and rows[0]["fwd_pkts_count"] == "1"
    old_row = db.query(TrafficFlow).filter_by(source="live").one()
    old_row.capture_features = {"fwd_pkts_count": 3, "protocol": 17, "obsolete_feature": 42}
    db.commit()
    legacy, = csv.DictReader(io.StringIO(live_training_export(db).body.decode()))
    assert legacy["client_payload_bytes"] == "" and legacy["fwd_pkts_count"] == "3"
    assert "obsolete_feature" not in legacy


def test_active_contract_matches_settings_and_rejects_reordered_artifact(monkeypatch):
    from importlib import import_module

    from app.config import Settings
    from app.ml.predictor import NIDSPredictor

    assert Settings.model_fields["DEBUG"].default is False
    active = NIDSPredictor()
    assert active.get_metadata()["feature_contract"] == "cic-payload-v2"
    assert active.get_metadata()["feature_names"] == settings.FEATURE_NAMES
    assert len(settings.FEATURE_NAMES) == 18
    altered = dict(active._model_data, feature_names=settings.FEATURE_NAMES[::-1])
    monkeypatch.setattr(import_module("app.ml.predictor"), "load_verified", lambda *a, **kw: altered)
    active.reload()
    assert not active.is_loaded and active.degraded


def test_capture_tree_shap_reconstructs_selected_raw_margin(db):
    import numpy as np
    import xgboost as xgb
    from app.services.attack_reference import TECHNIQUES

    data = predictor._model_data
    assert set(data["labels"]) <= TECHNIQUES.keys()
    flow, = FlowExtractor.extract_flows([PacketParser.parse_header(packets()[1])])
    event = PCAPAnalyzer.record_flow(db, flow, "live")
    db.commit()
    shap = db.query(TrafficFlow).one().to_dict()["shap"]
    assert event["shap"] == shap
    features = predictor.model_inputs({**flow, "protocol": flow["protocol_num"]})
    names = data["feature_names"]
    matrix = xgb.DMatrix(np.asarray([[features[k] for k in names]], dtype=float), feature_names=names)
    margins = data["model"].get_booster().predict(matrix, output_margin=True)[0]
    column = data["labels"].index(event["prediction"])
    assert set(shap["contributions"]) == set(names)
    assert shap["base"] + sum(shap["contributions"].values()) == pytest.approx(margins[column], abs=1e-4)


def test_invalid_capture_rolls_back_and_cleans_temp(db, tmp_path, monkeypatch):
    path = tmp_path / "source.pcap"
    wrpcap(str(path), packets())
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    monkeypatch.setattr(settings, "UPLOAD_DIR", uploads)
    content = io.BytesIO(path.read_bytes()[:-3])
    bad = UploadFile(file=content, filename="outside/capture.pcap")
    with pytest.raises(HTTPException) as exc:
        analyze_pcap_file(bad, db)
    assert exc.value.status_code == 400
    assert db.query(TrafficFlow).count() == 0 and list(uploads.iterdir()) == []
    monkeypatch.setattr(settings, "MAX_UPLOAD_SIZE", 16)
    content.seek(0)
    with pytest.raises(HTTPException) as exc:
        analyze_pcap_file(bad, db)
    assert exc.value.status_code == 413 and list(uploads.iterdir()) == []


def test_shortened_capture_uses_original_packet_length(tmp_path):
    import struct
    raw = bytes(packets()[1])
    path = tmp_path / "headers.pcap"
    path.write_bytes(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
                     + struct.pack("<IIII", 1000, 0, len(raw), 1400) + raw)
    flow = FlowExtractor.extract_flows(PacketParser.parse_pcap(path))[0]
    assert flow["total_bytes"] == flow["avg_pkt_size"] == 1400


def test_damaged_optional_summary_model_preserves_flow_analysis(db, tmp_path, monkeypatch):
    from app.ml.summary_model import load_summary_model
    monkeypatch.setattr(settings, "MODEL_DIR", tmp_path)
    (tmp_path / "summary_model.joblib").write_bytes(b"invalid artifact")
    load_summary_model.cache_clear()
    try:
        event = predict_single_flow(PredictionRequest(flow_duration=1, fwd_pkts_count=2,
                                    bwd_pkts_count=2, total_bytes=256), db)
        assert event["summary_estimate"] is None
        assert db.query(TrafficFlow).count() == 1
    finally:
        load_summary_model.cache_clear()


def test_multiflow_write_is_atomic(db, tmp_path, monkeypatch):
    path = tmp_path / "sample.pcap"
    wrpcap(str(path), packets())
    original = PCAPAnalyzer.record_flow

    def fail_second(db, flow, source, **kwargs):
        if flow["protocol_num"] == 17 and flow["destination_port"] == 7:
            raise RuntimeError("Injected write failure")
        return original(db, flow, source, **kwargs)

    monkeypatch.setattr(PCAPAnalyzer, "record_flow", staticmethod(fail_second))
    with pytest.raises(RuntimeError):
        PCAPAnalyzer.process_file(db, path, path.name)
    assert db.query(TrafficFlow).count() == db.query(Alert).count() == 0


def test_manual_rule_match_policy_and_provenance(db, monkeypatch):
    monkeypatch.setattr(predictor, "_model_data", None)
    request = PredictionRequest(flow_duration=0.1, fwd_pkts_count=40, bwd_pkts_count=0,
                                total_bytes=2560, packet_rate=400, syn_flag_cnt=32, ack_flag_cnt=0)
    event = predict_single_flow(request, db)
    assert event["prediction"] == "SYN burst" and event["source"] == "manual"
    assert event["feature_importance"] == [] and event["confidence"] == 0
    alert = db.query(Alert).one()
    assert alert.to_dict()["degraded"] is True and not alert.model_loaded
    assert db.query(TrafficFlow).one().to_dict()["degraded"] is True
    saved = db.query(TrafficFlow).one().to_dict()
    assert (saved["detection_method"], saved["model_used"], saved["confidence"]) == ("heuristic", "Header rules", None)
    assert (alert.source, alert.detection_method, alert.model_used) == ("manual", "heuristic", "Header rules")
    assert any("32 SYN" in line for line in alert.evidence)
    assert db.query(Prediction).one().model_name == "Header rules"
    db.add(AlertPolicy(id=1, enabled=False, threshold=20))
    db.commit()
    assert not predict_single_flow(request, db)["alert_generated"]
    assert db.query(Alert).count() == 1


def test_batched_capture_preserves_order_rule_priority_and_confidence(db, monkeypatch):
    calls = []

    class Estimator:
        classes_ = [1, 0]

        def predict_proba(self, frame):
            calls.append(frame["destination_port"].tolist())
            return [[.95, .05] if port == 80 else [.01, .99] for port in frame["destination_port"]]

    monkeypatch.setattr(predictor, "_model_data", {
        "model": Estimator(), "feature_names": ["destination_port"],
        "idx_to_label": {0: "BENIGN", 1: "Web Attack"}
    })
    monkeypatch.setattr(PCAPAnalyzer, "BATCH_SIZE", 3)
    base, = FlowExtractor.extract_flows([PacketParser.parse_header(packets()[1])])
    flows = [{**base, "destination_port": 80},
             {**base, "fwd_pkts_count": 1500, "packet_rate": 2000},
             base, base]
    events = list(PCAPAnalyzer.record_capture(db, flows, "live"))
    db.commit()
    assert calls == [[80, 53], [53]]
    assert [e["prediction"] for e in events] == ["Web Attack", "UDP Flood", "BENIGN", "BENIGN"]
    saved = [row.to_dict() for row in db.query(TrafficFlow).order_by(TrafficFlow.id)]
    assert [row["confidence"] for row in saved] == [.95, None, .99, .99]
    assert [row["model_used"] for row in saved] == ["Estimator", "Header rules", "Estimator", "Estimator"]
    assert db.query(Alert).count() == 2


def test_batch_invalid_probability_does_not_discard_valid_neighbors(monkeypatch):
    class Estimator:
        classes_ = [0, 1]

        def predict_proba(self, frame):
            return [[float("nan"), 0] if value == 1 else [.05, .95] for value in frame["protocol"]]

    monkeypatch.setattr(predictor, "_inference_failed", False)
    monkeypatch.setattr(predictor, "_model_data", {
        "model": Estimator(), "feature_names": ["protocol"], "idx_to_label": {0: "BENIGN", 1: "Other"}
    })
    results = predictor.classify_batch([{"protocol": value} for value in [6, 1, 17]])
    assert [r.prediction for r in results] == ["Other", "BENIGN", "Other"]
    assert [r.degraded for r in results] == [False, True, False]
    assert predictor.degraded


def test_single_packet_cannot_establish_port_scan_or_login_failure(monkeypatch):
    monkeypatch.setattr(predictor, "_model_data", None)
    features = {"protocol": 6, "destination_port": 22, "flow_duration": 0,
                "syn_flag_cnt": 1, "fwd_pkts_count": 1, "packet_rate": 0}
    result = predictor.classify(features)
    assert result.prediction == "BENIGN" and result.detection_method == "heuristic"


@pytest.mark.parametrize("protocol,label", [(17, "UDP Flood"), (1, "ICMP Flood"), (58, "ICMP Flood")])
def test_full_flow_flood_uses_measured_protocol(protocol, label):
    result = predictor.classify(dict(protocol=protocol, fwd_pkts_count=6000, bwd_pkts_count=3,
                                     packet_rate=3000, flow_duration=2))
    assert (result.prediction, result.detection_method) == (label, "heuristic")


def test_pcap_syn_burst_raises_alert_with_loaded_model(db, tmp_path, monkeypatch):
    class BenignModel:
        def predict(self, frame):
            return ["BENIGN"]

    monkeypatch.setattr(predictor, "_model_data", {"model": BenignModel()})
    frames = []
    link = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    network = IP(src="192.0.2.1", dst="198.51.100.2")
    for port, flags, count in [(50001, "S", 64), (50002, "PA", 1200)]:
        template = link / network / TCP(sport=port, dport=443, flags=flags)
        if flags == "PA":
            template = template / (b"x" * 1024)
        for i in range(count):
            packet = template.copy()
            packet.time = 1000 + i * .0005
            frames.append(packet)
    path = tmp_path / "tcp-flows.pcap"
    wrpcap(str(path), sorted(frames, key=lambda p: p.time))
    report = PCAPAnalyzer.process_file(db, path, path.name)
    burst, transfer = report["flows"]
    assert (burst["prediction"], burst["detection_method"], burst["model_loaded"]) == ("SYN burst", "heuristic", True)
    assert burst["alert_generated"] and burst["severity"] in {"High", "Critical"}
    alert = db.query(Alert).one()
    assert alert.attack_type == "SYN burst" and alert.source_port == 50001
    assert any("64 SYN, 0 ACK" in line for line in alert.evidence)
    assert (transfer["prediction"], transfer["detection_method"], transfer["alert_generated"]) == ("BENIGN", "model", False)
    assert transfer["byte_count"] > 1_000_000


def test_missing_ack_measurement_does_not_trigger_syn_burst(monkeypatch):
    monkeypatch.setattr(predictor, "_model_data", None)
    features = dict(protocol=6, fwd_pkts_count=64, bwd_pkts_count=0, packet_rate=1000,
                    flow_duration=.064, syn_flag_cnt=64)
    assert predictor.classify(features).prediction == "BENIGN"
    # A fast one-way capture of acknowledged TCP data also takes the benign fallback.
    features.update(fwd_pkts_count=2000, syn_flag_cnt=1, ack_flag_cnt=1999)
    assert predictor.classify(features).prediction == "BENIGN"


def test_history_delete_preserves_alerts_and_other_flows(db):
    from app.api.traffic import delete_traffic_flow
    request = PredictionRequest(flow_duration=1, fwd_pkts_count=5000, bwd_pkts_count=1,
                                total_bytes=300000, protocol=17)
    predict_single_flow(request, db)
    predict_single_flow(request, db)
    first, second = db.query(TrafficFlow).order_by(TrafficFlow.id).all()
    identifier = first.id
    timestamp = datetime.fromisoformat(first.to_dict()["timestamp"])
    assert db.query(Alert).count() == 2
    assert delete_traffic_flow(identifier, timestamp, db).status_code == 204
    assert db.query(TrafficFlow).one().id == second.id and db.query(Alert).count() == 2
    with pytest.raises(HTTPException) as missing:
        delete_traffic_flow(identifier, timestamp, db)
    assert missing.value.status_code == 404


def test_delete_all_flow_history(db):
    from app.api.traffic import delete_traffic_history
    request = PredictionRequest(flow_duration=1, fwd_pkts_count=5000, bwd_pkts_count=1,
                                total_bytes=300000, protocol=17)
    for _ in range(2):
        predict_single_flow(request, db)
    db.query(TrafficFlow).first().source = "live"
    db.commit()
    assert delete_traffic_history(db) == {"deleted": 2}
    assert db.query(TrafficFlow).count() == 0
    assert db.query(Alert).count() == db.query(Prediction).count() == 2
    assert delete_traffic_history(db) == {"deleted": 0}


def test_manual_summary_examples_and_corroboration(db):
    # Exercise the same endpoint, schema and persistence used by the form.
    def submit(host, duration, forward, reverse, size, sport, port, protocol, **extra):
        return predict_single_flow(PredictionRequest(
            source_ip=f"192.0.2.{host}", destination_ip="192.0.2.20", flow_duration=duration,
            fwd_pkts_count=forward, bwd_pkts_count=reverse, total_bytes=size, source_port=sport,
            destination_port=port, protocol=protocol, **extra), db)

    ssh = (10, 2.5, 120, 8, 18500, 48321, 22, 6)
    probe = (50, .2, 3, 1, 180, 49000)
    flood = (.8, 25000, 3, 1800000, 51000, 443, 6)
    examples = [
        (ssh, "BENIGN"), ((30, .5, 15000, 2, 950000, 45000, 80, 6), "DoS"),
        ((41, *flood), "DoS"), ((*probe, 8080, 6), "BENIGN"),
        ((60, .4, 20000, 0, 1200000, 52000, 53, 17), "UDP Flood"),
        ((70, .6, 18000, 0, 1400000, 0, 0, 1), "ICMP Flood"),
        ((100, 15, 45, 60, 85000, 48321, 443, 6), "BENIGN"),
    ]
    for inputs, expected in examples:
        result = submit(*inputs)
        assert result["prediction"] == expected
        assert result["detection_method"] == "heuristic"
        assert result["alert_generated"] == (expected != "BENIGN")
        assert all("TCP flag counts" not in line for line in result["explanation"])
    assert submit(41, *flood)["prediction"] == "DoS"
    assert submit(42, *flood)["prediction"] == "DDoS"
    assert submit(*probe, 8081, 6)["prediction"] == "BENIGN"
    assert submit(*probe, 8082, 6)["prediction"] == "Port Scan"
    assert submit(*ssh, failed_sign_ins=8)["prediction"] == "Brute Force"
    stored = db.query(Prediction).order_by(Prediction.id).first().get_features_dict()
    assert stored["packet_rate"] == 128 / 2.5 and stored["avg_pkt_size"] == 18500 / 128
    assert "syn_flag_cnt" not in stored


@pytest.mark.parametrize("field,value", [
    ("flow_duration", -1), ("source_port", 65536), ("packet_rate", float("inf")),
    ("syn_flag_cnt", 3), ("source_ip", "invalid"), ("protocol", 256)
])
def test_bounds(field, value):
    params = dict(flow_duration=1, fwd_pkts_count=1, bwd_pkts_count=1, total_bytes=100)
    with pytest.raises(ValidationError):
        PredictionRequest(**{**params, field: value})


def test_model_class_order_scaler_and_failed_inference(monkeypatch):
    class Estimator:
        classes_ = [2, 0]

        def predict_proba(self, inputs):
            assert list(inputs) == [42]
            return [[0.9, 0.1]]

    class Scaler:
        def transform(self, values):
            return [42]

    monkeypatch.setattr(predictor, "_model_data", {
        "model": Estimator(), "model_name": "Logistic Regression", "scaler": Scaler(),
        "feature_names": ["protocol"], "idx_to_label": {0: "BENIGN", 2: "Other"}
    })
    result = predictor.classify({"protocol": 17})
    assert (result.prediction, result.detection_method, result.confidence) == ("Other", "model", 0.9)
    monkeypatch.setitem(predictor._model_data["idx_to_label"], 2, " Normal ")
    assert predictor.classify({"protocol": 17}).prediction == "BENIGN"
    monkeypatch.delitem(predictor._model_data, "scaler")
    result = predictor.classify({"protocol": 17})
    assert (result.detection_method, result.model_used) == ("heuristic", "Header rules")


@pytest.mark.parametrize("limit", ["packets", "flows"])
def test_pcap_limit_preserves_existing_history(db, tmp_path, monkeypatch, limit):
    from app.api.health import get_health

    monkeypatch.setattr(predictor, "_model_data", None)
    req = PredictionRequest(flow_duration=1, fwd_pkts_count=2, bwd_pkts_count=1, total_bytes=180)
    prior = predict_single_flow(req, db)
    assert prior["degraded"] and not prior["model_loaded"]
    assert get_health(db)["degraded"]
    existing = db.query(TrafficFlow).one().id
    path = tmp_path / "input.pcap"
    wrpcap(str(path), packets())
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    monkeypatch.setattr(settings, "UPLOAD_DIR", uploads)
    if limit == "packets":
        monkeypatch.setattr(PacketParser, "MAX_PACKETS", 2)
    else:
        monkeypatch.setattr(FlowExtractor, "MAX_FLOWS", 1)
    with pytest.raises(HTTPException) as exc:
        analyze_pcap_file(UploadFile(file=io.BytesIO(path.read_bytes()), filename=path.name), db)
    assert exc.value.status_code == 400 and "limit" in exc.value.detail
    assert db.query(TrafficFlow).one().id == existing
    assert db.query(Alert).count() == 0 and list(uploads.iterdir()) == []


def test_live_flow_history_keeps_recent_packets_as_older_packets_expire():
    from app.network.flow_extractor import LiveFlowHistory

    history = LiveFlowHistory()
    for timestamp in (100, 110, 116):
        packet = IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=50000, dport=443, flags="A")
        packet.time = timestamp
        flow, = FlowExtractor.extract_flows([PacketParser.parse_header(packet)], history=history)
    assert flow["fwd_pkts_count"] == 1
    assert flow["capture_context"]["fwd_pkts_count"] == 2
    assert flow["capture_context"]["flow_duration"] == 6
