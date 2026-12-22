from typing import List, Optional, Tuple

from app.models.traffic_flow import TrafficFlow
from app.services.observation import scoped
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session, defer


class FlowService:
    @staticmethod
    def create_flow(
        db: Session,
        source_ip: str,
        destination_ip: str,
        protocol: str,
        source_port: int,
        destination_port: int,
        duration: float,
        packet_count: int,
        byte_count: int,
        prediction: str = "BENIGN",
        threat_score: float = 0.0,
        *, source="legacy", timestamp=None, model_loaded=None, degraded=None, commit=True
    ) -> TrafficFlow:
        flow = TrafficFlow(
            source_ip=source_ip,
            source=source,
            timestamp=timestamp,
            model_loaded=model_loaded, degraded=degraded,
            destination_ip=destination_ip,
            protocol=protocol,
            source_port=source_port,
            destination_port=destination_port,
            duration=duration,
            packet_count=packet_count,
            byte_count=byte_count,
            prediction=prediction,
            threat_score=threat_score
        )
        db.add(flow)
        if commit:
            db.commit()
            db.refresh(flow)
        return flow

    @staticmethod
    def get_flows(
        db: Session,
        protocol: Optional[str] = None,
        prediction: Optional[str] = None,
        search: Optional[str] = None,
        page: int = 1,
        limit: int = 50,
        source=None, hours=None
    ) -> Tuple[List[TrafficFlow], int]:
        query = scoped(db.query(TrafficFlow), TrafficFlow, source, hours)

        if protocol:
            query = query.filter(TrafficFlow.protocol == protocol)
        # The UI distinguishes a rule miss from a measured BENIGN prediction.
        rule_label = "No rule matched"
        rule_miss = (TrafficFlow.prediction == "BENIGN") & or_(
            TrafficFlow.detection_method == "heuristic", TrafficFlow.degraded.is_(True)
        )
        if prediction:
            query = query.filter(rule_miss if prediction == rule_label else TrafficFlow.prediction == prediction)
        if search:
            query = query.filter(
                or_(
                    TrafficFlow.source_ip.contains(search, autoescape=True),
                    TrafficFlow.destination_ip.contains(search, autoescape=True),
                    TrafficFlow.prediction.contains(search, autoescape=True),
                    TrafficFlow.protocol.contains(search, autoescape=True),
                    rule_miss if search.casefold() in rule_label.casefold() else False,
                )
            )

        total_count = query.with_entities(TrafficFlow.id).count()
        flows = (query.options(defer(TrafficFlow.capture_features))
                 .order_by(desc(TrafficFlow.timestamp), desc(TrafficFlow.id))
                 .offset((page - 1) * limit).limit(limit).all())
        return flows, total_count
