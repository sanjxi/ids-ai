from datetime import datetime, timedelta, timezone

from app.ml.predictor import Detection
from app.models.traffic_flow import TrafficFlow
from app.services.risk_engine import RiskEngine


def assess_manual_summary(db, features):
    """Screen partial measurements without feeding invented values to the estimator."""
    f = features
    proto, port = f["protocol"], f["destination_port"]
    forward, reverse = f["fwd_pkts_count"], f["bwd_pkts_count"]
    rate = f.get("packet_rate", 0)
    source, target = f["source_ip"], f["destination_ip"]
    known_pair = "Unknown" not in (source, target)
    now = datetime.fromtimestamp(f["start_time"], timezone.utc)
    recent = db.query(TrafficFlow).filter(
        TrafficFlow.source == "manual", TrafficFlow.destination_ip == target,
        TrafficFlow.timestamp.between(now - timedelta(minutes=5), now),
    )
    label = "BENIGN"
    reason = "No suspicious pattern matched the supplied summary measurements."
    if f.get("failed_sign_ins", 0) >= 5:
        label = "Brute Force"
        reason = f"The supplied authentication evidence records {f['failed_sign_ins']} failed sign-ins."
    elif proto in (1, 6, 17, 58) and forward >= 1000 and rate >= 1000 and forward >= 10 * max(1, reverse):
        label = {1: "ICMP Flood", 58: "ICMP Flood", 17: "UDP Flood", 6: "DoS"}[proto]
        reason = "High packet rate and predominantly forward traffic match the flood screening rule."
        if proto == 6 and known_pair:
            other = recent.filter(
                TrafficFlow.protocol == "TCP", TrafficFlow.destination_port == port,
                TrafficFlow.source_ip.notin_([source, "Unknown"]),
                TrafficFlow.prediction.in_(["DoS", "DDoS"]),
                TrafficFlow.duration > 0, TrafficFlow.packet_count >= 1000,
                TrafficFlow.packet_count >= 1000 * TrafficFlow.duration,
            ).first()
            if other:
                label = "DDoS"
                reason += " A flood-like manual entry from a different source targeted this service within five minutes of submission."
            else:
                reason += " Only one source is evidenced for this service in the current manual-input window."
    elif proto == 6 and rate > 300 and f.get("syn_flag_cnt", 0) > 20 and f.get("ack_flag_cnt") == 0:
        label = "SYN burst"
        reason = "Repeated SYNs, high packet rate and zero recorded ACKs match the SYN burst rule."
    elif proto == 6 and forward + reverse <= 5 and f["flow_duration"] <= 1:
        reason = "One short TCP exchange can be a port probe or a normal connection. Look for the same source probing different ports."
        if known_pair:
            ports = recent.filter(
                TrafficFlow.protocol == "TCP", TrafficFlow.source_ip == source,
                TrafficFlow.packet_count <= 5, TrafficFlow.duration <= 1,
                TrafficFlow.destination_port != port,
            ).with_entities(TrafficFlow.destination_port).distinct().limit(2).all()
            if len(ports) == 2:
                label = "Port Scan"
                reason = "Short TCP exchanges from this source reached at least three ports on this destination within five minutes of manual submission."
    elif proto == 6 and port in (21, 22, 3389) and forward > reverse:
        reason = "Traffic to a login service can include repeated authentication attempts. Enter the observed failed sign-ins from authentication logs to assess brute force."
    score, severity = RiskEngine.calculate_threat_score(label, 0.0, f)
    return Detection(label, 0.0, score, severity, "heuristic", "Header rules", []), reason
