import csv
import io
from datetime import datetime
from hashlib import sha256
from typing import Annotated, Optional

from app.database import get_db
from app.models.alert import Alert
from app.models.audit import audit
from app.schemas.alert import AlertUpdateStatus
from app.security import admin_db, audited_db
from app.services.alert_service import AlertService
from app.services.attack_reference import attack_reference
from app.services.observation import ObservationSource, utc_string
from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import delete
from sqlalchemy.orm import Session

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
    page: int = Query(1, ge=1, le=2**31 - 1),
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


@router.get("/alerts/export.csv")
def export_alerts(filters: dict = Depends(alert_filters), db: Session = Depends(get_db)):
    rows = (AlertService.matching_alerts(db, **filters)
            .order_by(Alert.timestamp.desc(), Alert.id.desc()).yield_per(250))

    def csv_rows():
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["id", "first_seen", "last_seen", "count", "source", "source_ip", "destination_ip",
                         "source_port", "destination_port", "protocol", "attack_type", "severity", "status",
                         "threat_score", "detection_method", "confidence", "mitre_id"])
        for row in rows:
            values = [row.id, utc_string(row.first_seen or row.timestamp), utc_string(row.timestamp),
                      row.occurrences, row.source, row.source_ip, row.destination_ip, row.source_port,
                      row.destination_port, row.protocol, row.attack_type, row.severity, row.status, row.threat_score,
                      row.detection_method, row.confidence if row.detection_method == "model" else None,
                      (attack_reference(row.attack_type) or {}).get("id")]
            writer.writerow(["'" + v if isinstance(v, str) and v.lstrip().startswith(("=", "+", "-", "@"))
                             else v for v in values])
            if output.tell() >= 65536:
                yield output.getvalue()
                output.seek(0)
                output.truncate()
        yield output.getvalue()

    return StreamingResponse(csv_rows(), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="alerts.csv"'})


def selection_digest(rows):
    # SQLite can reuse a deleted ID. Include the observation time in each identity.
    digest = sha256()
    for identifier, timestamp, status, occurrences in sorted(rows):
        digest.update(f"{identifier}:{timestamp}:{status}:{occurrences}\n".encode())
    return digest.hexdigest()


@router.get("/alerts/deletion-preview")
def preview_alert_deletion(filters: dict = Depends(alert_filters), db: Session = Depends(get_db)):
    matches = AlertService.matching_alerts(db, **filters)
    rows = matches.with_entities(Alert.id, Alert.timestamp, Alert.status, Alert.occurrences).all()
    return {"count": len(rows), "through_id": max((row.id for row in rows), default=0),
            "selection": selection_digest(rows)}


@router.delete("/alerts")
def delete_matching_alerts(
    through_id: int = Query(..., ge=1, le=2**63 - 1),
    selection: str = Query(..., pattern=r"^[0-9a-f]{64}$"),
    selected_id: int | None = Query(None, ge=1, le=2**63 - 1),
    filters: dict = Depends(alert_filters),
    db: Session = Depends(admin_db),
):
    matches = AlertService.matching_alerts(db, **filters).filter(Alert.id <= through_id)
    # Check the exact rows affected by this statement before committing. A status
    # change, expiring time filter or concurrent deletion invalidates the preview.
    statement = delete(Alert).where(Alert.id.in_(matches.with_entities(Alert.id).statement))
    removed = db.execute(statement.returning(Alert.id, Alert.timestamp, Alert.status, Alert.occurrences),
                         execution_options={"synchronize_session": False}).all()
    if selection_digest(removed) != selection:
        db.rollback()
        raise HTTPException(409, "Matching alerts changed. Review the refreshed list and try again.")
    audit(db, "alerts.delete_matching", {**filters, "through_id": through_id}, len(removed))
    db.commit()
    return {"deleted": len(removed), "selected_deleted": any(row.id == selected_id for row in removed)}


@router.delete("/alerts/{alert_id}")
def delete_alert(alert_id: Annotated[int, Path(ge=1, le=2**63 - 1)], timestamp: datetime, db: Session = Depends(admin_db)):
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
def get_alert_detail(alert_id: Annotated[int, Path(ge=1, le=2**63 - 1)], db: Session = Depends(get_db)):
    alert = AlertService.get_alert_by_id(db, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert with ID {alert_id} not found.")
    return alert.to_dict()

@router.post("/alerts/{alert_id}/status")
def update_alert_status(alert_id: Annotated[int, Path(ge=1, le=2**63 - 1)], body: AlertUpdateStatus, db: Session = Depends(audited_db)):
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
