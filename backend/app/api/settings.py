from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database import get_db
from app.services.alert_policy import AlertPolicy

router = APIRouter()


class AlertSettings(BaseModel):
    enabled: bool
    threshold: int = Field(ge=0, le=100)


@router.get("/settings/alerts", response_model=AlertSettings)
def get_alert_settings(db: Session = Depends(get_db)):
    return db.get(AlertPolicy, 1)


@router.put("/settings/alerts", response_model=AlertSettings)
def save_alert_settings(body: AlertSettings, db: Session = Depends(get_db)):
    row = db.get(AlertPolicy, 1)
    row.enabled = body.enabled
    row.threshold = body.threshold
    db.commit()
    return body
