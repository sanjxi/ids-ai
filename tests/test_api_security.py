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


def test_every_http_operation_requires_authentication(client):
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


def test_websocket_requires_key(client, monkeypatch):
    api, _ = client
    with pytest.raises(WebSocketDisconnect) as exc:
        with api.websocket_connect("/api/ws/monitoring?mode=demo"):
            pytest.fail("Unauthenticated monitor accepted")
    assert exc.value.code == 1008
    monkeypatch.setattr("app.api.websocket._local_request", lambda connection: True)
    with api.websocket_connect("/api/ws/monitoring?mode=demo", subprotocols=["ids-ai", "key.fixture-analyst"]) as ws:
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
