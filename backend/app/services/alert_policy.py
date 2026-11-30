from sqlalchemy import Boolean, Column, Integer
from app.database import Base


class AlertPolicy(Base):
    __tablename__ = "alert_policy"
    id = Column(Integer, primary_key=True)
    enabled = Column(Boolean, nullable=False, default=True)
    threshold = Column(Integer, nullable=False, default=20)


def should_alert(db, prediction, threat_score):
    if prediction.upper() in {"BENIGN", "NORMAL"}:
        return False
    # One policy read per transaction, including multi-flow capture imports.
    transaction = db.get_transaction()
    cached = db.info.get("alert_policy")
    if cached is None or transaction is None or cached[0] is not transaction:
        policy = db.get(AlertPolicy, 1)
        cached = (db.get_transaction(), policy.enabled if policy else True,
                  policy.threshold if policy else 20)
        db.info["alert_policy"] = cached
    return cached[1] and threat_score >= cached[2]
