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
