import csv
import io
from datetime import datetime, timedelta, timezone
from typing import Annotated, Optional

from app.config import settings
from app.database import get_db
from app.models.audit import audit
from app.models.traffic_flow import TrafficFlow
from app.security import audited_db
from app.services.flow_service import FlowService
from app.services.observation import ObservationSource
from fastapi import APIRouter, Depends, HTTPException, Path, Query
from fastapi.responses import Response
from sqlalchemy import func
from sqlalchemy.orm import Session

router = APIRouter()


@router.delete("/traffic")
def delete_traffic_history(db: Session = Depends(audited_db)):
    removed = db.query(TrafficFlow).delete(synchronize_session=False)
    audit(db, "traffic.delete_all", {}, removed)
    db.commit()
    return {"deleted": removed}


@router.delete("/traffic/{flow_id}", status_code=204)
def delete_traffic_flow(flow_id: Annotated[int, Path(ge=1, le=2**63 - 1)], timestamp: datetime, db: Session = Depends(audited_db)):
    if timestamp.tzinfo is None:
        raise HTTPException(422, "Include the flow timestamp with its timezone.")
    observed = timestamp.astimezone(timezone.utc).replace(tzinfo=None)
    removed = db.query(TrafficFlow).filter(
        TrafficFlow.id == flow_id, TrafficFlow.timestamp == observed
    ).delete(synchronize_session=False)
    if not removed:
        raise HTTPException(404, "This flow is no longer in history.")
    audit(db, "traffic.delete", {"id": flow_id, "timestamp": timestamp.isoformat()}, 1)
    db.commit()
    return Response(status_code=204)


@router.get("/traffic/live/timeline")
def live_timeline(db: Session = Depends(get_db)):
    end = datetime.now(timezone.utc).replace(second=0, microsecond=0, tzinfo=None)
    start = end - timedelta(minutes=14)
    minute = (func.strftime("%Y-%m-%d %H:%M", TrafficFlow.timestamp) if db.bind.dialect.name == "sqlite"
              else func.date_trunc("minute", TrafficFlow.timestamp))
    rows = db.query(minute, func.count(TrafficFlow.id), func.sum(TrafficFlow.packet_count),
                    func.sum(TrafficFlow.byte_count)).filter(
        TrafficFlow.source == "live", TrafficFlow.timestamp >= start,
        TrafficFlow.timestamp < end + timedelta(minutes=1)).group_by(minute).all()
    counts = {str(bucket)[:16]: (flows, packets, size) for bucket, flows, packets, size in rows}
    points = []
    for offset in range(15):
        t = start + timedelta(minutes=offset)
        flows, packets, size = counts.get(t.strftime("%Y-%m-%d %H:%M"), (0, 0, 0))
        points.append(dict(time=t.strftime("%H:%M"), flows=flows, packets=packets, bytes=size))
    return points


@router.get("/traffic/live/training.csv")
def live_training_export(db: Session = Depends(get_db)):
    rows = db.query(TrafficFlow.id, TrafficFlow.capture_features).filter(
        TrafficFlow.source == "live", TrafficFlow.capture_features.isnot(None)
    ).order_by(TrafficFlow.timestamp.desc(), TrafficFlow.id.desc()).limit(5000)
    output = io.StringIO()
    columns = dict.fromkeys([*settings.FEATURE_NAMES, *settings.WIRE_FEATURE_NAMES])
    writer = csv.DictWriter(output, fieldnames=["flow_id", *columns, "label"])
    writer.writeheader()
    for identifier, features in rows:
        # Older captures can include features outside the current training schema.
        writer.writerow({"flow_id": identifier, **{name: features.get(name) for name in columns}, "label": ""})
    return Response(output.getvalue(), media_type="text/csv", headers={
        "Content-Disposition": 'attachment; filename="live-flows.csv"'})

@router.get("/traffic")
def list_traffic_flows(
    protocol: Optional[str] = None,
    prediction: Optional[str] = None,
    search: Optional[str] = None,
    source: Optional[ObservationSource] = None,
    hours: Optional[int] = Query(None, ge=1, le=8760),
    page: int = Query(1, ge=1, le=2**31 - 1),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db)
):
    flows, total = FlowService.get_flows(
        db=db,
        protocol=protocol,
        prediction=prediction,
        search=search,
        source=source, hours=hours,
        page=page,
        limit=limit
    )

    return {
        "total": total,
        "page": page,
        "limit": limit,
        "total_pages": (total + limit - 1) // limit if total > 0 else 1,
        "items": [f.to_dict() for f in flows]
    }
