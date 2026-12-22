from app.database import get_db
from app.models.alert import Alert
from app.models.traffic_flow import TrafficFlow
from app.services.observation import ObservationSource, scoped
from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

router = APIRouter()


def distribution(query, column, limit=None):
    count = func.count()
    groups = query.with_entities(column, count).group_by(column).order_by(count.desc(), column)
    if limit is not None:
        groups = groups.limit(limit)
    return [{"name": value, "count": n} for value, n in groups]


def flow_totals(flows, is_normal):
    normal_flag = case((is_normal, 1), else_=0)
    try:
        return flows.with_entities(
            func.count(TrafficFlow.id), func.sum(TrafficFlow.byte_count), func.sum(normal_flag)
        ).one()
    except OperationalError as error:
        if flows.session.get_bind().dialect.name != "sqlite" or "integer overflow" not in str(error.orig):
            raise
    # SQLite SUM is signed 64-bit. Stream only on overflow to keep exact integer totals.
    total = byte_count = normal = 0
    for size, good in flows.with_entities(TrafficFlow.byte_count, normal_flag).yield_per(1000):
        total += 1
        byte_count += size or 0
        normal += good
    return total, byte_count, normal


@router.get("/dashboard")
def get_dashboard_metrics(
    source: ObservationSource | None = None,
    hours: int | None = Query(None, ge=1, le=8760),
    db: Session = Depends(get_db),
):
    flows = scoped(db.query(TrafficFlow), TrafficFlow, source, hours)
    alerts = scoped(db.query(Alert), Alert, source, hours)
    is_normal = TrafficFlow.prediction.in_(["BENIGN", "Normal"])
    total, byte_count, normal = flow_totals(flows, is_normal)
    open_alerts = alerts.filter(Alert.status.in_(["New", "Investigating"]))
    severity = distribution(open_alerts, Alert.severity)
    priority = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
    highest = max((s["name"] for s in severity), key=lambda s: priority.get(s, 0), default="None")

    # Group by the complete UTC date as well as the hour, including all flows in each bucket.
    if db.get_bind().dialect.name == "sqlite":
        bucket = func.strftime("%Y-%m-%d %H:00", TrafficFlow.timestamp)
    else:
        bucket = func.date_trunc("hour", TrafficFlow.timestamp)
    buckets = flows.with_entities(bucket, func.count(TrafficFlow.id),
        func.sum(case((is_normal, 1), else_=0))).group_by(bucket).order_by(bucket.desc()).limit(24).all()
    sources = distribution(scoped(db.query(TrafficFlow), TrafficFlow, hours=hours), TrafficFlow.source)
    return {
        "summary": {
            "total_traffic_bytes": byte_count or 0,
            "total_flows": total,
            "normal_traffic_count": normal or 0,
            "malicious_traffic_count": total - (normal or 0),
            "critical_alerts_count": next((s["count"] for s in severity if s["name"] == "Critical"), 0),
            "active_threat_level": highest.upper(),
            "open_alert_count": sum(s["count"] for s in severity),
        },
        "source_counts": {s["name"]: s["count"] for s in sources},
        "known_attack_types": [label for label, in db.query(Alert.attack_type).distinct().order_by(Alert.attack_type)],
        "attack_distribution": distribution(alerts, Alert.attack_type),
        "severity_distribution": distribution(alerts, Alert.severity),
        "protocol_distribution": distribution(flows, TrafficFlow.protocol),
        "top_source_ips": distribution(flows, TrafficFlow.source_ip, 5),
        "top_dest_ports": [{"name": f"Port {s['name']}", "count": s["count"]}
                           for s in distribution(flows, TrafficFlow.destination_port, 5)],
        "recent_alerts": [a.to_dict() for a in alerts.order_by(Alert.timestamp.desc(), Alert.id.desc()).limit(10)],
        "traffic_timeline": [{"timestamp": str(t), "total_flows": n, "normal_flows": good,
                              "malicious_flows": n - good} for t, n, good in reversed(buckets)],
    }
