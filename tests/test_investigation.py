import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.api.dashboard import get_dashboard_metrics
from app.api.settings import AlertSettings, save_alert_settings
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
            "SELECT id, prediction, source FROM traffic_flows"
        ).all() == [(9, "Port Scan", "legacy")]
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
