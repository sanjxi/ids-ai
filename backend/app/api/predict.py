import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.ml.summary_model import predict_summary
from app.models.prediction import Prediction
from app.network.packet_parser import PacketParser
from app.network.pcap_analyzer import PCAPAnalyzer
from app.schemas.prediction import PredictionRequest, PredictionResponse

router = APIRouter()


@router.post("/predict", response_model=PredictionResponse)
def predict_single_flow(req: PredictionRequest, db: Session = Depends(get_db)):
    features = req.measured_features()
    flow = {
        **features, "source_ip": features.get("source_ip", "Unknown"),
        "destination_ip": features.get("destination_ip", "Unknown"),
        "source_port": req.source_port, "destination_port": req.destination_port,
        "protocol": PacketParser.protocol_name(req.protocol), "protocol_num": req.protocol,
        "start_time": datetime.now(timezone.utc).timestamp()
    }
    try:
        estimate = predict_summary(flow)
        event = PCAPAnalyzer.record_flow(db, flow, "manual", include_importance=True)
        event["summary_estimate"] = estimate
        db.add(Prediction(
            model_name=event["model_used"], prediction=event["prediction"], confidence=event["confidence"],
            threat_score=event["threat_score"], features=json.dumps(features)
        ))
        db.commit()
    except Exception:
        db.rollback()
        raise
    return event
