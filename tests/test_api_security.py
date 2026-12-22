import sys
from hashlib import sha256
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool
from starlette.websockets import WebSocketDisconnect

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app import database
from app.config import APIKeyRecord, settings
from app.models.audit import AuditLog
from app.schema_upgrade import initialize_schema
from app.services.alert_service import AlertService

LOCAL_SOCKET = "ws://127.0.0.1:8006/api/ws/monitoring?mode=demo"
ADMIN = {"X-API-Key": "fixture-admin"}
ANALYST = {"X-API-Key": "fixture-analyst"}


def test_setup_keys_round_trip(tmp_path, monkeypatch, capsys):
    import create_api_keys
    from app.config import Settings
    from app.security import identify

    monkeypatch.delenv("API_KEYS", raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    create_api_keys.main()
    analyst, admin, _, assignment = capsys.readouterr().out.splitlines()
    config = tmp_path / ".env"
    config.write_text(assignment, encoding="utf-8")
    monkeypatch.setattr(settings, "API_KEYS", Settings(_env_file=config).API_KEYS)
    for line, role in ((analyst, "analyst"), (admin, "admin")):
        raw = line.split()[-1]
        assert raw not in assignment
        assert identify(raw).role == role
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    with pytest.raises(SystemExit, match="interactive"):
        create_api_keys.main()


@pytest.fixture
def client(monkeypatch):
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(settings, "SEED_DEMO_DATA", False)
    monkeypatch.setattr(settings, "API_KEYS", {
        name: APIKeyRecord(role=role, sha256=sha256(f"fixture-{role}".encode()).hexdigest())
        for name, role in (("alex", "analyst"), ("sam", "admin"))
    })
    from app.main import app
    initialize_schema(engine)
    with Session(engine) as db:
        app.dependency_overrides[database.get_db] = lambda: db
        try:
            with TestClient(app, raise_server_exceptions=False) as browser:
                yield browser, db
        finally:
            app.dependency_overrides.pop(database.get_db)
    engine.dispose()


def seed(db):
    return AlertService.create_alert(db, "192.0.2.1", "192.0.2.2", "TCP", 51515, 443,
                                     "Web Attack", .91, 80, "High", source="live")


def test_remote_http_operations_require_authentication(client):
    api, _ = client
    assert api.get("/api/health").status_code == 200
    paths = api.get("/openapi.json").json()["paths"]
    for path, operations in paths.items():
        if not path.startswith("/api/") or path == "/api/health":
            continue
        for method in operations:
            url = path.replace("{alert_id}", "1").replace("{flow_id}", "1")
            assert api.request(method.upper(), url).status_code == 401, (method, path)
    assert api.get("/api/me", headers={"X-API-Key": "invalid"}).status_code == 401
    assert api.get("/api/me", headers=ANALYST).json() == {"name": "alex", "role": "analyst"}
    for url in ["/api/dashboard", "/api/traffic", "/api/analytics", "/api/alerts", "/api/models",
                "/api/settings/alerts", "/api/traffic/live/timeline", "/api/traffic/live/training.csv"]:
        assert api.get(url, headers=ANALYST).status_code == 200, url


@pytest.fixture
def local_client(client, monkeypatch):
    api, _ = client
    monkeypatch.setattr(settings, "LOCAL_DASHBOARD", True)
    with TestClient(api.app, base_url="http://127.0.0.1:8006", client=("127.0.0.1", 45000),
                    headers={"Origin": "http://127.0.0.1:3000"}) as local:
        yield local


def test_dashboard_without_key(local_client, client, monkeypatch):
    _, db = client
    monkeypatch.setattr(settings, "API_KEYS", {})
    assert local_client.get("/api/me").json() == {"name": "local-dashboard", "role": "analyst"}
    for url in ("/api/dashboard", "/api/traffic", "/api/alerts", "/api/settings/alerts", "/api/models"):
        assert local_client.get(url).status_code == 200, url
    row = seed(db).to_dict()
    url = f"/api/alerts/{row['id']}"
    assert local_client.post(url + "/status", json={"status": "Investigating"}).status_code == 200
    assert db.query(AuditLog).one().who == "local-dashboard"
    assert local_client.delete(url, params={"timestamp": row["timestamp"]}).status_code == 403
    with local_client.websocket_connect(LOCAL_SOCKET, subprotocols=["ids-ai"]) as ws:
        assert ws.accepted_subprotocol == "ids-ai"
        assert ws.receive_json()["data"]["state"] == "running"
        ws.send_text("stop")


def test_local_access_boundaries(client, local_client, monkeypatch):
    api, _ = client
    assert api.get("/api/me", headers={"Host": "localhost"}).status_code == 401
    for headers in ({"Host": "untrusted.example"}, {"Origin": "https://untrusted.example"},
                    {"Origin": "http://localhost:9999"}, {"Origin": "null"}, {"X-API-Key": "invalid"}):
        assert local_client.get("/api/me", headers=headers).status_code == 401
        with pytest.raises(WebSocketDisconnect):
            with local_client.websocket_connect(LOCAL_SOCKET, headers=headers):
                pytest.fail("Invalid local request accepted")
    monkeypatch.setattr(settings, "LOCAL_DASHBOARD", False)
    assert local_client.get("/api/me").status_code == 401
    assert local_client.get("/api/me", headers=ADMIN).json()["role"] == "admin"


def test_websocket_requires_key_outside_local_mode(client, local_client, monkeypatch):
    api, _ = client
    with pytest.raises(WebSocketDisconnect) as exc:
        with api.websocket_connect("/api/ws/monitoring?mode=demo"):
            pytest.fail("Unauthenticated monitor accepted")
    assert exc.value.code == 1008
    monkeypatch.setattr(settings, "LOCAL_DASHBOARD", False)
    with local_client.websocket_connect(LOCAL_SOCKET, subprotocols=["ids-ai", "key.fixture-analyst"]) as ws:
        assert ws.accepted_subprotocol == "ids-ai"
        assert ws.receive_json()["data"]["state"] == "running"
        ws.send_text("stop")


def test_roles_preview_conflict_and_transactional_audit(client):
    api, db = client
    first = seed(db).to_dict()
    url = f"/api/alerts/{first['id']}"
    old = api.get("/api/alerts/deletion-preview", headers=ADMIN).json()
    assert api.delete(url, headers=ANALYST, params={"timestamp": first["timestamp"]}).status_code == 403
    assert api.delete("/api/alerts", headers=ANALYST, params=old).status_code == 403
    assert api.post(url + "/status", headers=ANALYST, json={"status": "Investigating"}).status_code == 200
    assert api.delete("/api/alerts", headers=ADMIN, params=old).status_code == 409
    assert db.query(AuditLog).count() == 1
    assert api.delete(url, headers=ADMIN, params={"timestamp": first["timestamp"]}).status_code == 200
    seed(db)
    preview = api.get("/api/alerts/deletion-preview?source=live", headers=ADMIN).json()
    assert api.delete("/api/alerts", headers=ADMIN, params={**preview, "source": "live"}).json()["deleted"] == 1
    logs = db.query(AuditLog).order_by(AuditLog.id).all()
    assert [(a.who, a.action, a.count) for a in logs] == [
        ("alex", "alerts.status", 1), ("sam", "alerts.delete", 1), ("sam", "alerts.delete_matching", 1)]
    assert logs[0].filters["from"] == "New" and logs[2].filters["source"] == "live"
    assert all(a.time and "fixture-" not in str(a.filters) for a in logs)


def test_traffic_deletions_are_audited(client):
    api, db = client
    data = dict(flow_duration=2, fwd_pkts_count=2, bwd_pkts_count=2, total_bytes=500)
    assert api.post("/api/predict", headers=ANALYST, json=data).status_code == 200
    row = api.get("/api/traffic", headers=ANALYST).json()["items"][0]
    assert api.delete(f"/api/traffic/{row['id']}", headers=ADMIN, params={"timestamp": row["timestamp"]}).status_code == 204
    assert api.delete("/api/traffic", headers=ADMIN).json() == {"deleted": 0}
    assert [(a.who, a.count) for a in db.query(AuditLog).order_by(AuditLog.id)] == [("sam", 1), ("sam", 0)]


def test_errors_have_traceable_id_and_no_exception_details(client, monkeypatch, caplog):
    api, _ = client
    def fail(*args, **kwargs):
        raise RuntimeError("internal query failure")
    monkeypatch.setattr(AlertService, "get_alerts", fail)
    response = api.get("/api/alerts", headers=ANALYST)
    assert response.status_code == 500
    request_id = response.headers["X-Request-ID"]
    assert response.json() == {"detail": "An internal server error occurred.", "request_id": request_id}
    assert request_id in caplog.text and "internal query failure" in caplog.text
    assert api.get("/api/health").headers["X-Request-ID"] != request_id


def test_alert_window_csv_and_changed_count(client, monkeypatch):
    import csv
    import io
    from datetime import datetime, timedelta, timezone

    from app.models.alert import Alert

    api, db = client
    monkeypatch.setattr(settings, "ALERT_GROUP_SECONDS", 10)
    start = datetime.now(timezone.utc)
    def record(offset, **changes):
        fields = dict(timestamp=start + timedelta(seconds=offset), source="live",
                      source_ip="192.0.2.1", destination_ip="192.0.2.2", protocol="TCP",
                      source_port=12345, destination_port=443, attack_type="SYN burst",
                      confidence=0, severity="High", threat_score=80, shap=None, detection_method="heuristic")
        result = AlertService.record_detection(db, **{**fields, **changes})
        db.commit()
        return result
    assert record(0)
    preview = api.get("/api/alerts/deletion-preview", headers=ADMIN).json()
    assert not record(0, destination_port=80, threat_score=70)
    assert api.delete("/api/alerts", headers=ADMIN, params=preview).status_code == 409
    assert not record(10)
    assert record(21)
    assert record(22, source="demo")
    assert record(22, attack_type="DoS")
    assert record(22, source_ip="192.0.2.3")
    assert record(22, destination_ip="192.0.2.5")
    first = db.get(Alert, 1).to_dict()
    assert first["count"] == 3 and first["mitre"]["id"] == "T1498.001"
    assert first["first_seen"] != first["last_seen"]
    response = api.get("/api/alerts/export.csv?source=live&attack_type=SYN%20burst", headers=ANALYST)
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert len(rows) == 4 and rows[-1]["count"] == "3"
    assert rows[-1]["confidence"] == "" and rows[-1]["mitre_id"] == "T1498.001"
    monkeypatch.setattr(settings, "ALERT_GROUP_SECONDS", 0)
    assert record(22)


def test_uploaded_capture_retains_explanation_and_grouping(local_client, tmp_path, monkeypatch):
    from scapy.all import IP, TCP, UDP, Ether, wrpcap

    monkeypatch.setattr(settings, "UPLOAD_DIR", tmp_path)
    monkeypatch.setattr(settings, "ALERT_GROUP_SECONDS", 300)
    ethernet = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    ip = IP(src="192.0.2.10", dst="192.0.2.53")
    # Entirely offline records. One measured flow, then two windows for one rule alert.
    packets = [ethernet / ip / UDP(sport=50000, dport=53)]
    packets[0].time = 1000
    for port in (50100, 50101):
        for i in range(25):
            packet = ethernet / ip / TCP(sport=port, dport=443, flags="S")
            packet.time = 1000 + port - 50100 + i * 0.001
            packets.append(packet)
    path = tmp_path / "fixture.pcap"
    wrpcap(str(path), packets)
    result = local_client.post("/api/analyze-pcap", files={"file": (path.name, path.read_bytes())})
    assert result.status_code == 200
    report = result.json()
    measured, first, grouped = report["flows"]
    assert len(measured["shap"]["contributions"]) == 18
    assert first["mitre"]["id"] == "T1498.001"
    assert first["alert_created"] and grouped["alert_generated"] and not grouped["alert_created"]
    assert report["alerts_generated"] == sum(item["alert_created"] for item in report["flows"])
    alerts = local_client.get("/api/alerts?source=pcap&attack_type=SYN%20burst").json()
    assert alerts["total"] == 1 and alerts["items"][0]["count"] == 2
    assert list(tmp_path.iterdir()) == [path]


def test_large_volume_does_not_break_dashboard(local_client):
    for size in (2**62, 2**62 + 1):
        data = dict(flow_duration=60, fwd_pkts_count=5, bwd_pkts_count=5, total_bytes=size)
        assert local_client.post("/api/predict", json=data).status_code == 200
    result = local_client.get("/api/dashboard?source=manual")
    assert result.status_code == 200
    assert result.json()["summary"]["total_traffic_bytes"] == 2**63 + 1


def test_invalid_numeric_input_returns_validation_error(local_client):
    response = local_client.post("/api/predict", headers={"Content-Type": "application/json"},
                                 content='{"flow_duration":1e400,"fwd_pkts_count":1,"bwd_pkts_count":0,"total_bytes":1}')
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"][-1] == "flow_duration"
    assert local_client.get("/api/traffic").json()["total"] == 0


def test_oversized_page_returns_validation_error(local_client):
    for route in ("alerts", "traffic"):
        response = local_client.get(f"/api/{route}", params={"page": 2**63})
        assert response.status_code == 422
    assert local_client.get(f"/api/alerts/{2**63}").status_code == 422


def test_filter_traffic_by_visible_rule_result(local_client, client):
    from app.services.flow_service import FlowService

    _, db = client
    for method, degraded, prediction in [
        ("model", False, "BENIGN"), ("heuristic", False, "BENIGN"),
        (None, True, "BENIGN"), ("heuristic", True, "SYN burst"),
    ]:
        flow = FlowService.create_flow(db, "192.0.2.1", "192.0.2.2", "TCP", 51000, 443,
                                       1, 5, 100, prediction, degraded=degraded, commit=False)
        flow.detection_method = method
    db.commit()
    for params in ({"prediction": "No rule matched"}, {"search": "no rule"}):
        response = local_client.get("/api/traffic", params=params).json()
        assert response["total"] == 2
        assert all(item["prediction"] == "BENIGN" and item["detection_method"] != "model"
                   for item in response["items"])
