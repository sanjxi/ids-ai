from pydantic import BaseModel


class PcapFlowItem(BaseModel):
    timestamp: str
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: int
    destination_port: int
    duration: float
    packet_count: int
    byte_count: int
    prediction: str
    confidence: float
    threat_score: float
    severity: str
    explanation: list[str]
    source: str
    model_loaded: bool
    degraded: bool
    detection_method: str
    model_used: str
    alert_generated: bool
    alert_created: bool
    shap: dict | None
    mitre: dict | None


class PcapAnalysisResponse(BaseModel):
    filename: str
    file_size_bytes: int
    processed_at: str
    source: str
    total_packets: int
    analyzed_packets: int
    skipped_packets: int
    total_flows: int
    normal_flows: int
    suspicious_flows: int
    overall_threat_score: float
    overall_severity: str
    attack_categories: dict[str, int]
    protocol_distribution: dict[str, int]
    severity_distribution: dict[str, int]
    alerts_generated: int
    flows: list[PcapFlowItem]
