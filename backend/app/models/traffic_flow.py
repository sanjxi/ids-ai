from app.database import Base
from app.services.attack_reference import attack_reference
from app.services.observation import utc_now, utc_string
from sqlalchemy import JSON, Boolean, Column, DateTime, Float, Integer, String


class TrafficFlow(Base):
    __tablename__ = "traffic_flows"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=utc_now, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    destination_ip = Column(String(45), nullable=False, index=True)
    protocol = Column(String(10), nullable=False, index=True)
    source_port = Column(Integer, nullable=False)
    destination_port = Column(Integer, nullable=False)
    duration = Column(Float, nullable=False)       # seconds
    packet_count = Column(Integer, nullable=False)
    byte_count = Column(Integer, nullable=False)
    prediction = Column(String(50), default="BENIGN", index=True)
    threat_score = Column(Float, default=0.0)

    model_loaded = Column(Boolean)
    degraded = Column(Boolean)
    detection_method = Column(String(20))
    model_used = Column(String(100))
    confidence = Column(Float)
    shap = Column(JSON(none_as_null=True))
    source = Column(String(16), nullable=False, server_default="legacy", index=True)
    capture_features = Column(JSON(none_as_null=True), nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": utc_string(self.timestamp),
            "source": self.source,
            "model_loaded": self.model_loaded,
            "degraded": self.degraded,
            "detection_method": self.detection_method,
            "model_used": self.model_used,
            "confidence": self.confidence,
            "source_ip": self.source_ip,
            "destination_ip": self.destination_ip,
            "protocol": self.protocol,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "duration": round(self.duration, 6),
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "prediction": self.prediction,
            "shap": self.shap,
            "mitre": attack_reference(self.prediction),
            "threat_score": round(self.threat_score, 1)
        }
