import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.api.alerts import delete_alert, delete_matching_alerts, list_alerts, preview_alert_deletion
from app.api.dashboard import get_dashboard_metrics
from app.api.settings import AlertSettings, save_alert_settings
from app.models.alert import Alert
from app.models.traffic_flow import TrafficFlow
from app.schema_upgrade import initialize_schema
from app.services.alert_policy import should_alert
from app.services.alert_service import AlertService
from app.services.flow_service import FlowService


def test_legacy_migration_preserves_data_and_saved_policy():
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE alerts (id INTEGER PRIMARY KEY, status TEXT)")
        conn.exec_driver_sql("INSERT INTO alerts VALUES (7, 'Investigating')")
        conn.exec_driver_sql("CREATE TABLE traffic_flows (id INTEGER PRIMARY KEY, prediction TEXT)")
        conn.exec_driver_sql("INSERT INTO traffic_flows VALUES (9, 'Port Scan')")

    initialize_schema(engine)
    with Session(engine) as db:
        assert should_alert(db, "Port Scan", 20)
        save_alert_settings(AlertSettings(enabled=True, threshold=80), db)
        assert not should_alert(db, "Port Scan", 79.9)
        assert should_alert(db, "Port Scan", 80)
        assert not should_alert(db, "BENIGN", 100)
        save_alert_settings(AlertSettings(enabled=False, threshold=80), db)

    initialize_schema(engine)
    with engine.connect() as conn:
        assert conn.exec_driver_sql(
            "SELECT id, status, source, evidence FROM alerts"
        ).all() == [(7, "Investigating", "legacy", None)]
        assert conn.exec_driver_sql(
            "SELECT id, prediction, source, detection_method, model_used, confidence FROM traffic_flows"
        ).all() == [(9, "Port Scan", "legacy", None, None, None)]
        assert conn.exec_driver_sql(
            "SELECT id, enabled, threshold FROM alert_policy"
        ).all() == [(1, 0, 80)]


def test_source_and_time_filters_apply_to_dashboard_and_alerts():
    engine = create_engine("sqlite://")
    initialize_schema(engine)
    now = datetime.now(timezone.utc)
    endpoints = dict(source_ip="192.0.2.2", destination_ip="192.0.2.3",
                     source_port=6000, destination_port=443, protocol="TCP")
    with Session(engine) as db:
        for source, time, label, status in [
            ("demo", now, "DoS", "New"),
            ("pcap", now, "Port Scan", "Investigating"),
            ("pcap", now - timedelta(days=1), "Port Scan", "Resolved"),
        ]:
            FlowService.create_flow(db, **endpoints, duration=1, packet_count=2, byte_count=80,
                                    prediction=label, source=source, timestamp=time, commit=False)
            AlertService.create_alert(db, **endpoints, attack_type=label, confidence=.98,
                                      threat_score=90, severity="Critical", status=status,
                                      source=source, timestamp=time, commit=False)
        db.commit()
        scoped = get_dashboard_metrics(source="pcap", hours=1, db=db)
        assert scoped["source_counts"] == {"demo": 1, "pcap": 1}
        assert scoped["summary"]["total_flows"] == scoped["summary"]["open_alert_count"] == 1
        assert scoped["attack_distribution"] == [{"name": "Port Scan", "count": 1}]
        assert scoped["recent_alerts"][0]["timestamp"].endswith("Z")
        alerts, total = AlertService.get_alerts(db, source="pcap", hours=1)
        assert total == 1 and alerts[0].status == "Investigating"
        all_times = get_dashboard_metrics(source="pcap", hours=None, db=db)
        assert len(all_times["traffic_timeline"]) == 2
        assert all_times["summary"]["critical_alerts_count"] == 1


@pytest.fixture
def alert_db():
    engine = create_engine("sqlite://")
    initialize_schema(engine)
    with Session(engine) as db:
        yield db
    engine.dispose()


def add_alert(db, **changes):
    fields = dict(source_ip="192.0.2.10", destination_ip="192.0.2.20", source_port=50000,
                  destination_port=443, protocol="TCP", source="live", attack_type="Web Attack",
                  severity="High", confidence=.9, threat_score=75)
    return AlertService.create_alert(db, **{**fields, **changes})


@pytest.mark.parametrize("term", ["%", "_"])
def test_search_characters_do_not_expand_deletion_or_flow_filters(alert_db, term):
    add_alert(alert_db)
    FlowService.create_flow(alert_db, "192.0.2.10", "192.0.2.20", "TCP", 50000, 443, 1, 2, 80)
    assert preview_alert_deletion({"search": term}, alert_db)["count"] == 0
    assert FlowService.get_flows(alert_db, search=term) == ([], 0)


def test_confidence_histogram_boundaries_exclude_rules_and_demo(alert_db):
    from app.api.analytics import get_analytics
    for value in [0, .6999, .70, .7999, .8, .90, 1.0]:
        add_alert(alert_db, detection_method="model", confidence=value)
    add_alert(alert_db, detection_method="heuristic", confidence=0)
    add_alert(alert_db, detection_method="model", source="demo")
    assert [entry["count"] for entry in get_analytics(alert_db)["confidence_histogram"]] == [2, 1, 2, 2]


def test_delete_matching_alerts_includes_all_pages_and_excludes_new_arrivals(alert_db):
    db = alert_db
    filters = dict(source="live", hours=1, severity="High", status="New",
                   attack_type="Web Attack", search="192.0.2.10")
    for _ in range(26):
        add_alert(db)
    for change in (dict(source="demo"), dict(timestamp=datetime.now(timezone.utc) - timedelta(days=2)),
                   dict(severity="Critical"), dict(status="Resolved"), dict(attack_type="DoS"),
                   dict(source_ip="192.0.2.99")):
        add_alert(db, **change)
    FlowService.create_flow(db, "192.0.2.10", "192.0.2.20", "TCP", 50000, 443, 1, 2, 80)
    page = list_alerts(page=2, limit=25, filters=filters, db=db)
    preview = preview_alert_deletion(filters, db)
    assert len(page["items"]) == 1
    assert page["total"] == preview["count"] == 26
    newest = add_alert(db).id
    result = delete_matching_alerts(preview["through_id"], preview["selection"], page["items"][0]["id"], filters, db)
    assert result == {"deleted": 26, "selected_deleted": True}
    assert db.query(Alert).count() == 7
    assert AlertService.matching_alerts(db, **filters).one().id == newest
    assert db.query(TrafficFlow).count() == 1
    assert get_dashboard_metrics(source=None, hours=None, db=db)["summary"]["open_alert_count"] == 6


def test_changed_alert_selection_rolls_back_even_with_same_count(alert_db):
    db = alert_db
    first = add_alert(db)
    second = add_alert(db, status="Resolved")
    add_alert(db)
    filters = {"status": "New"}
    preview = preview_alert_deletion(filters, db)
    first.status, second.status = "Resolved", "New"
    db.commit()
    with pytest.raises(HTTPException) as exc:
        delete_matching_alerts(preview["through_id"], preview["selection"], None, filters, db)
    assert exc.value.status_code == 409
    assert db.query(Alert).count() == 3
    all_rows = preview_alert_deletion({}, db)
    assert delete_matching_alerts(all_rows["through_id"], all_rows["selection"], None, {}, db)["deleted"] == 3
    assert preview_alert_deletion({}, db)["count"] == 0


def test_delete_one_alert_checks_identity_on_retry(alert_db):
    db = alert_db
    identifier = add_alert(db).id
    timestamp = db.get(Alert, identifier).timestamp.replace(tzinfo=timezone.utc)
    with pytest.raises(HTTPException) as exc:
        delete_alert(identifier, timestamp - timedelta(seconds=1), db)
    assert exc.value.status_code == 404
    assert db.query(Alert).count() == 1
    assert delete_alert(identifier, timestamp, db) == {"deleted": 1}
    with pytest.raises(HTTPException) as exc:
        delete_alert(identifier, timestamp, db)
    assert exc.value.status_code == 404
