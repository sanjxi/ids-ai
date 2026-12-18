from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from app.cic_features import capture_inputs
from app.config import settings
from app.ml.explainer import NIDSExplainer
from app.ml.manual_rules import assess_manual_summary
from app.ml.predictor import predictor
from app.network.flow_extractor import FlowExtractor
from app.network.packet_parser import PacketParser
from app.services.alert_policy import should_alert
from app.services.alert_service import AlertService
from app.services.attack_reference import attack_reference
from app.services.flow_service import FlowService


class PCAPAnalyzer:
    BATCH_SIZE = 256

    @classmethod
    def record_capture(cls, db, flows, source):
        """Classify bounded batches and preserve the caller's transaction and flow order."""
        for start in range(0, len(flows), cls.BATCH_SIZE):
            batch = flows[start:start + cls.BATCH_SIZE]
            rows = [{**flow, "protocol": flow["protocol_num"]} for flow in batch]
            results = predictor.classify_batch(rows, include_importance=False)
            for flow, result in zip(batch, results, strict=True):
                yield cls.record_flow(db, flow, source, result=result)

    @staticmethod
    def record_flow(db, flow, source, *, include_importance=False, result=None):
        """Classify one observed flow and stage its records in the caller's transaction."""
        timestamp = datetime.fromtimestamp(flow["start_time"], timezone.utc)
        features = {**flow, "protocol": flow["protocol_num"]}
        reason = None
        if source == "manual":
            model_fields = predictor.get_metadata().get("feature_names") or settings.FEATURE_NAMES
            if (not predictor.is_loaded or not set(model_fields).issubset(predictor.model_inputs(features))
                    or features.get("failed_sign_ins", 0) >= 5):
                result, reason = assess_manual_summary(db, features)
        if result is None:
            result = predictor.classify(features)
        evidence = NIDSExplainer.generate_explanation(result.prediction, result.confidence, features, result.detection_method)
        if reason:
            evidence.append(reason)
        context = flow.get("capture_context")
        if (context and result.detection_method == "model"
                and predictor.get_metadata().get("feature_contract") == "cic-payload-v2"):
            evidence.append(f"ML used {context['flow_duration']:.3f} s of TCP history across capture updates.")
        endpoints = {key: flow[key] for key in
                     ("source_ip", "destination_ip", "source_port", "destination_port", "protocol")}
        counts = {
            "duration": flow["flow_duration"],
            "packet_count": flow["fwd_pkts_count"] + flow["bwd_pkts_count"], "byte_count": flow["total_bytes"]
        }
        model_status = {"model_loaded": result.model_loaded, "degraded": result.degraded}
        stored_flow = FlowService.create_flow(
            db, **endpoints, **counts, **model_status, prediction=result.prediction, threat_score=result.threat_score,
            source=source, timestamp=timestamp, commit=False
        )
        stored_flow.detection_method = result.detection_method
        stored_flow.model_used = result.model_used
        stored_flow.confidence = result.confidence if result.detection_method == "model" else None
        stored_flow.shap = result.shap
        alert_generated = should_alert(db, result.prediction, result.threat_score)
        alert_created = False
        if source == "live":
            # Export only this interval. A model's rolling TCP history can overlap prior rows.
            measurements = {key: features[key] for key in settings.WIRE_FEATURE_NAMES if key in features}
            try:
                inputs = capture_inputs(features)
            except KeyError:
                # Header-only sources lack measured payload lengths. Leave those fields blank.
                inputs = {}
            measurements.update({key: value.item() if hasattr(value, "item") else value
                                 for key, value in inputs.items()})
            stored_flow.capture_features = measurements
        if alert_generated:
            alert_created = AlertService.record_detection(
                db, **endpoints, **model_status, attack_type=result.prediction, confidence=result.confidence,
                threat_score=result.threat_score, severity=result.severity,
                source=source, timestamp=timestamp, detection_method=result.detection_method,
                model_used=result.model_used, evidence=evidence, shap=result.shap
            )
        event = {
            **endpoints, **counts, "timestamp": timestamp.isoformat(), "source": source,
            "prediction": result.prediction, "confidence": result.confidence,
            "threat_score": result.threat_score, "severity": result.severity, "explanation": evidence,
            "detection_method": result.detection_method, "model_used": result.model_used,
            **model_status,
            "alert_generated": alert_generated, "alert_created": alert_created,
            "shap": result.shap, "mitre": attack_reference(result.prediction),
        }
        if include_importance:
            event["feature_importance"] = result.feature_importance
        return event

    @classmethod
    def process_file(cls, db, file_path, original_filename):
        packet_count = 0
        skipped_packets = 0

        def supported_headers(headers):
            nonlocal packet_count, skipped_packets
            for header in headers:
                packet_count += 1
                if header is None:
                    skipped_packets += 1
                else:
                    yield header

        with closing(PacketParser.iter_headers(file_path)) as headers:
            flows = FlowExtractor.extract_flows(supported_headers(headers))
        report = {
            "filename": original_filename, "file_size_bytes": Path(file_path).stat().st_size,
            "processed_at": datetime.now(timezone.utc).isoformat(), "source": "pcap",
            "total_packets": packet_count, "analyzed_packets": packet_count - skipped_packets,
            "skipped_packets": skipped_packets, "total_flows": len(flows),
            "normal_flows": 0, "suspicious_flows": 0, "alerts_generated": 0,
            "overall_threat_score": 0.0, "overall_severity": "Normal", "attack_categories": {},
            "protocol_distribution": {}, "severity_distribution": {}, "flows": []
        }
        try:
            for event in cls.record_capture(db, flows, "pcap"):
                report["flows"].append(event)
                pred = event["prediction"]
                if pred in ("BENIGN", "Normal"):
                    report["normal_flows"] += 1
                else:
                    report["suspicious_flows"] += 1
                    categories = report["attack_categories"]
                    categories[pred] = categories.get(pred, 0) + 1
                for group, key in (("protocol_distribution", "protocol"), ("severity_distribution", "severity")):
                    counts = report[group]
                    counts[event[key]] = counts.get(event[key], 0) + 1
                report["alerts_generated"] += int(event["alert_created"])
                if event["threat_score"] > report["overall_threat_score"]:
                    report["overall_threat_score"] = event["threat_score"]
                    report["overall_severity"] = event["severity"]
            db.commit()
        except Exception:
            db.rollback()
            raise
        return report
