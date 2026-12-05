import io
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException, UploadFile
from pydantic import ValidationError
from scapy.all import ARP, Ether, IP, IPv6, PcapNgWriter, UDP, wrpcap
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
    assert flows[1].source_ip == "2001:db8::1" and flows[1].destination_port == 9
    assert report["flows"][1]["detection_method"] == "heuristic"


def test_unidirectional_stats_and_idle_split():
    header = PacketParser.parse_header(packets()[1])
    first, later = FlowExtractor.extract_flows([header, {**header, "timestamp": header["timestamp"] + 200}])
    for flow in (first, later):
        assert flow["fwd_pkts_count"] == 1 and flow["bwd_pkts_count"] == 0
        assert flow["avg_pkt_size"] == flow["min_pkt_size"] == header["length"]
        assert flow["flow_duration"] == flow["packet_rate"] == flow["bytes_per_sec"] == 0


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
    assert rows[0]["protocol"] == "17" and rows[0]["fwd_pkts_count"] == "1"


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

    def fail_second(db, flow, source):
        if flow["source_ip"] == "2001:db8::1":
            raise RuntimeError("Injected write failure")
        return original(db, flow, source)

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
    assert (alert.source, alert.detection_method, alert.model_used) == ("manual", "heuristic", "Header rules")
    assert any("32 SYN" in line for line in alert.evidence)
    assert db.query(Prediction).one().model_name == "Header rules"
    db.add(AlertPolicy(id=1, enabled=False, threshold=20))
    db.commit()
    assert not predict_single_flow(request, db)["alert_generated"]
    assert db.query(Alert).count() == 1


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
