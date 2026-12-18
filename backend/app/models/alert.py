from sqlalchemy import Boolean, Column, Integer, String, Float, DateTime
from app.database import Base
from app.services.observation import utc_now, utc_string
from app.services.attack_reference import attack_reference
from sqlalchemy import JSON

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=utc_now, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False, index=True)
    protocol = Column(String(10), nullable=False, index=True)
    source_port = Column(Integer, nullable=False)
    destination_port = Column(Integer, nullable=False, index=True)
    attack_type = Column(String(50), nullable=False, index=True)
    confidence = Column(Float, nullable=False)
    threat_score = Column(Float, nullable=False)
    severity = Column(String(20), nullable=False, index=True)  # Normal, Low, Medium, High, Critical
    status = Column(String(30), default="New", index=True)     # New, Investigating, Resolved, False Positive

    model_loaded = Column(Boolean)
    degraded = Column(Boolean)
    source = Column(String(16), nullable=False, server_default="legacy", index=True)
    detection_method = Column(String(20))
    model_used = Column(String(100))
    evidence = Column(JSON)
    occurrences = Column(Integer, nullable=False, server_default="1")
    first_seen = Column(DateTime)
    shap = Column(JSON(none_as_null=True))

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": utc_string(self.timestamp),
            "first_seen": utc_string(self.first_seen or self.timestamp),
            "last_seen": utc_string(self.timestamp),
            "count": self.occurrences,
            "shap": self.shap,
            "mitre": attack_reference(self.attack_type),
            "source": self.source,
            "model_loaded": self.model_loaded,
            "degraded": self.degraded,
            "detection_method": self.detection_method,
            "model_used": self.model_used,
            "evidence": self.evidence or [],
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": self.protocol,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "attack_type": self.attack_type,
            "confidence": round(self.confidence, 4),
            "threat_score": round(self.threat_score, 1),
            "severity": self.severity,
            "status": self.status
        }
