from datetime import datetime, timezone
from typing import Annotated
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator


Count = Annotated[int, Field(ge=0, le=2**63 - 1)]
Measurement = Annotated[float, Field(ge=0, le=1e19)]
Port = Annotated[int, Field(ge=0, le=65535)]


class FeatureAttribution(BaseModel):
    feature: str
    value: float
    importance: float
    description: str


class PredictionRequest(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    flow_duration: Measurement = Field(description="Flow duration in seconds")
    fwd_pkts_count: Count
    bwd_pkts_count: Count
    total_bytes: Count
    payload_bytes: Count | None = None
    max_payload_bytes: Count | None = None
    packet_rate: Measurement = 0.0
    bytes_per_sec: Measurement = 0.0
    avg_pkt_size: Measurement = 0.0
    min_pkt_size: Measurement = 0.0
    max_pkt_size: Measurement = 0.0
    std_pkt_size: Measurement = 0.0
    fwd_pkt_len_mean: Measurement = 0.0
    fwd_pkt_len_std: Measurement = 0.0
    bwd_pkt_len_mean: Measurement = 0.0
    bwd_pkt_len_std: Measurement = 0.0
    syn_flag_cnt: Count = 0
    ack_flag_cnt: Count = 0
    fin_flag_cnt: Count = 0
    rst_flag_cnt: Count = 0
    psh_flag_cnt: Count = 0
    source_port: Port = 80
    destination_port: Port = 443
    protocol: int = Field(6, ge=0, le=255, description="IP protocol number")
    flow_iat_mean: Measurement = 0.0
    flow_iat_std: Measurement = 0.0
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    failed_sign_ins: Count | None = Field(None, description="Observed failed sign-ins for this flow, from authentication logs")

    def measured_features(self):
        """Preserve explicit zeros and compute only quantities implied by the totals."""
        features = self.model_dump(mode="json", exclude_unset=True, exclude_none=True)
        packets = self.fwd_pkts_count + self.bwd_pkts_count
        duration = self.flow_duration
        if duration > 0:
            features.setdefault("packet_rate", packets / duration)
            features.setdefault("bytes_per_sec", self.total_bytes / duration)
        features.setdefault("avg_pkt_size", self.total_bytes / packets)
        if packets > 1:
            features.setdefault("flow_iat_mean", duration / (packets - 1))
        return features

    @model_validator(mode="after")
    def check_packet_counts(self):
        packets = self.fwd_pkts_count + self.bwd_pkts_count
        if not 1 <= packets <= 2**63 - 1:
            raise ValueError("Total packet count must be between 1 and 2^63-1.")
        flags = (self.syn_flag_cnt, self.ack_flag_cnt, self.fin_flag_cnt, self.rst_flag_cnt, self.psh_flag_cnt)
        if max(flags) > packets:
            raise ValueError("A flag count cannot exceed the number of packets.")
        if self.payload_bytes is not None and self.payload_bytes > self.total_bytes:
            raise ValueError("Payload bytes cannot exceed total bytes.")
        if self.max_payload_bytes is not None and (self.payload_bytes is None or self.max_payload_bytes > self.payload_bytes):
            raise ValueError("Maximum payload requires a sufficient measured payload total.")
        if self.protocol != 6 and any(flags):
            raise ValueError("Only TCP flows can contain TCP flags.")
        if self.flow_duration > 0 and max(packets, self.total_bytes) / self.flow_duration > 1e19:
            raise ValueError("Duration is too short for the specified totals.")
        if self.min_pkt_size > self.max_pkt_size and "max_pkt_size" in self.model_fields_set:
            raise ValueError("Minimum packet size exceeds the maximum.")
        return self


class SummaryEstimate(BaseModel):
    review_reason: str | None = None
    prediction: str
    confidence: float
    model: str
    macro_f1: float
    test_rows: int
    dataset: str


class PredictionResponse(BaseModel):
    summary_estimate: SummaryEstimate | None = None
    alert_generated: bool
    alert_created: bool
    shap: dict | None
    mitre: dict | None
    prediction: str
    confidence: float
    threat_score: float
    severity: str
    explanation: list[str]
    feature_importance: list[FeatureAttribution]
    model_used: str
    model_loaded: bool
    degraded: bool
    detection_method: str
    source: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
