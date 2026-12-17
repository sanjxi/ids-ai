from datetime import datetime
from hashlib import sha256
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.database import get_db
from app.services.observation import ObservationSource, utc_string
from app.services.alert_service import AlertService
from app.models.alert import Alert
from app.models.audit import audit
from app.security import admin_db, audited_db
from app.schemas.alert import AlertUpdateStatus

router = APIRouter()


def alert_filters(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    attack_type: Optional[str] = None,
    search: Optional[str] = None,
    source: Optional[ObservationSource] = None,
    hours: Optional[int] = Query(None, ge=1, le=8760),
):
    return dict(severity=severity, status=status, attack_type=attack_type,
                search=search, source=source, hours=hours)


@router.get("/alerts")
def list_alerts(
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=200),
    filters: dict = Depends(alert_filters),
    db: Session = Depends(get_db),
):
    alerts, total = AlertService.get_alerts(db, page=page, limit=limit, **filters)
    return {
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": (total + limit - 1) // limit if total > 0 else 1,
        "items": [a.to_dict() for a in alerts]
    }


def selection_digest(rows):
    # SQLite can reuse a deleted ID. Include the observation time in each identity.
    digest = sha256()
    for identifier, timestamp, status in sorted(rows):
        digest.update(f"{identifier}:{timestamp}:{status}\n".encode())
    return digest.hexdigest()


@router.get("/alerts/deletion-preview")
def preview_alert_deletion(filters: dict = Depends(alert_filters), db: Session = Depends(get_db)):
    matches = AlertService.matching_alerts(db, **filters)
    rows = matches.with_entities(Alert.id, Alert.timestamp, Alert.status).all()
    return {"count": len(rows), "through_id": max((row.id for row in rows), default=0),
            "selection": selection_digest(rows)}


@router.delete("/alerts")
def delete_matching_alerts(
    through_id: int = Query(..., ge=1),
    selection: str = Query(..., pattern=r"^[0-9a-f]{64}$"),
    selected_id: int | None = Query(None, ge=1),
    filters: dict = Depends(alert_filters),
    db: Session = Depends(admin_db),
):
    matches = AlertService.matching_alerts(db, **filters).filter(Alert.id <= through_id)
    # Check the exact rows affected by this statement before committing. A status
    # change, expiring time filter or concurrent deletion invalidates the preview.
    statement = delete(Alert).where(Alert.id.in_(matches.with_entities(Alert.id).statement))
    removed = db.execute(statement.returning(Alert.id, Alert.timestamp, Alert.status),
                         execution_options={"synchronize_session": False}).all()
    if selection_digest(removed) != selection:
        db.rollback()
        raise HTTPException(409, "Matching alerts changed. Review the refreshed list and try again.")
    audit(db, "alerts.delete_matching", {**filters, "through_id": through_id}, len(removed))
    db.commit()
    return {"deleted": len(removed), "selected_deleted": any(row.id == selected_id for row in removed)}


@router.delete("/alerts/{alert_id}")
def delete_alert(alert_id: int, timestamp: datetime, db: Session = Depends(admin_db)):
    if timestamp.tzinfo is None:
        raise HTTPException(422, "Include the alert timestamp with its timezone.")
    statement = delete(Alert).where(Alert.id == alert_id).returning(Alert.timestamp)
    removed = db.execute(statement, execution_options={"synchronize_session": False}).first()
    if removed is None or utc_string(removed.timestamp) != utc_string(timestamp):
        db.rollback()
        raise HTTPException(404, "This alert is no longer in the list.")
    audit(db, "alerts.delete", {"id": alert_id, "timestamp": utc_string(timestamp)}, 1)
    db.commit()
    return {"deleted": 1}


@router.get("/alerts/{alert_id}")
def get_alert_detail(alert_id: int, db: Session = Depends(get_db)):
    alert = AlertService.get_alert_by_id(db, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert with ID {alert_id} not found.")
    return alert.to_dict()

@router.post("/alerts/{alert_id}/status")
def update_alert_status(alert_id: int, body: AlertUpdateStatus, db: Session = Depends(audited_db)):
    valid_statuses = ["New", "Investigating", "Resolved", "False Positive"]
    if body.status not in valid_statuses:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status '{body.status}'. Must be one of {valid_statuses}"
        )

    updated_alert = AlertService.update_alert_status(db, alert_id, body.status)
    if not updated_alert:
        raise HTTPException(status_code=404, detail=f"Alert with ID {alert_id} not found.")

    return updated_alert.to_dict()
