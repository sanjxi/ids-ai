from sqlalchemy import Column, DateTime, Integer, JSON, String

from app.database import Base
from app.services.observation import utc_now


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True)
    who = Column(String(100), nullable=False)
    action = Column(String(50), nullable=False)
    filters = Column(JSON, nullable=False)
    count = Column(Integer, nullable=False)
    time = Column(DateTime, default=utc_now, nullable=False, index=True)


def audit(db, action, filters, count):
    """Stage the audit record in the same transaction as the mutation."""
    db.add(AuditLog(who=db.info.get("actor", "internal"), action=action,
                    filters=filters, count=count))
