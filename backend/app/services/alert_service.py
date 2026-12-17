from typing import List, Optional, Tuple
from sqlalchemy.orm import Session
from app.services.observation import scoped
from sqlalchemy import or_, desc
from app.models.alert import Alert
from app.models.audit import audit

class AlertService:
    @staticmethod
    def create_alert(
        db: Session,
        source_ip: str,
        destination_ip: str,
        protocol: str,
        source_port: int,
        destination_port: int,
        attack_type: str,
        confidence: float,
        threat_score: float,
        severity: str,
        status: str = "New",
        *, source="legacy", timestamp=None, model_loaded=None, degraded=None, commit=True,
        detection_method=None, model_used=None, evidence=None
    ) -> Alert:
        alert = Alert(
            source_ip=source_ip,
            source=source,
            timestamp=timestamp,
            model_loaded=model_loaded, degraded=degraded,
            detection_method=detection_method,
            model_used=model_used,
            evidence=evidence,
            destination_ip=destination_ip,
            protocol=protocol,
            source_port=source_port,
            destination_port=destination_port,
            attack_type=attack_type,
            confidence=confidence,
            threat_score=threat_score,
            severity=severity,
            status=status
        )
        db.add(alert)
        if commit:
            db.commit()
            db.refresh(alert)
        return alert

    @staticmethod
    def matching_alerts(db: Session, *, severity=None, status=None, attack_type=None,
                        search=None, source=None, hours=None):
        query = scoped(db.query(Alert), Alert, source, hours)

        if severity:
            query = query.filter(Alert.severity == severity)
        if status:
            query = query.filter(Alert.status == status)
        if attack_type:
            query = query.filter(Alert.attack_type == attack_type)
        if search:
            query = query.filter(
                or_(
                    Alert.source_ip.contains(search, autoescape=True),
                    Alert.destination_ip.contains(search, autoescape=True),
                    Alert.attack_type.contains(search, autoescape=True),
                    Alert.protocol.contains(search, autoescape=True)
                )
            )

        return query

    @staticmethod
    def get_alerts(
        db: Session,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        attack_type: Optional[str] = None,
        search: Optional[str] = None,
        page: int = 1,
        limit: int = 50,
        source=None, hours=None
    ) -> Tuple[List[Alert], int]:
        query = AlertService.matching_alerts(
            db, severity=severity, status=status, attack_type=attack_type,
            search=search, source=source, hours=hours,
        )
        total_count = query.count()
        alerts = query.order_by(desc(Alert.timestamp), desc(Alert.id)).offset((page - 1) * limit).limit(limit).all()
        return alerts, total_count

    @staticmethod
    def get_alert_by_id(db: Session, alert_id: int) -> Optional[Alert]:
        return db.query(Alert).filter(Alert.id == alert_id).first()

    @staticmethod
    def update_alert_status(db: Session, alert_id: int, new_status: str) -> Optional[Alert]:
        alert = db.query(Alert).filter(Alert.id == alert_id).first()
        if not alert:
            return None
        audit(db, "alerts.status", {"id": alert_id, "from": alert.status, "to": new_status}, 1)
        alert.status = new_status
        db.commit()
        db.refresh(alert)
        return alert
