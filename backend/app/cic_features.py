"""Measurements with matching meanings in CIC flow tables and parsed IP packets."""
import numpy as np

DIRECTION_FIELDS = ("pkts_count", "payload_bytes", "payload_max", "payload_min", "payload_std", "span")
CAPTURE_FEATURE_NAMES = (
    "flow_duration", "protocol", "service_port", "first_tcp_window", "gap_max", "gap_min",
    *(f"{side}_{field}" for field in DIRECTION_FIELDS for side in ("client", "service")),
)


def cic_inputs(flow):
    """Accept a measured flow or columns of flows. Endpoint order is immaterial."""
    return {
        "flow_duration": flow["flow_duration"],
        "protocol": flow["protocol"],
        "lower_port": np.minimum(flow["source_port"], flow["destination_port"]),
        "higher_port": np.maximum(flow["source_port"], flow["destination_port"]),
        "smaller_direction_packets": np.minimum(flow["fwd_pkts_count"], flow["bwd_pkts_count"]),
        "larger_direction_packets": np.maximum(flow["fwd_pkts_count"], flow["bwd_pkts_count"]),
        "payload_bytes": flow["payload_bytes"],
        "max_payload_bytes": flow["max_payload_bytes"],
    }


def capture_inputs(flow):
    """Features shared by CIC time windows and passive capture, oriented by service port."""
    src, dst = flow["source_port"], flow["destination_port"]
    result = {"flow_duration": np.round(flow["flow_duration"], 6), "protocol": flow["protocol"],
              "service_port": np.minimum(src, dst), "first_tcp_window": flow["first_tcp_window"],
              "gap_max": flow["gap_max"], "gap_min": flow["gap_min"]}
    # Equal ports have no service-side ordering. Use symmetric pairs for those flows.
    for field in DIRECTION_FIELDS:
        fwd, bwd = flow["fwd_" + field], flow["bwd_" + field]
        result["client_" + field] = np.where(src == dst, np.maximum(fwd, bwd), np.where(src > dst, fwd, bwd))
        result["service_" + field] = np.where(src == dst, np.minimum(fwd, bwd), np.where(src > dst, bwd, fwd))
    return result


def capture_quality(metrics):
    """One deployment policy for the trainer and the verified artifact loader."""
    min_support, recall_floor, precision_floor, macro_floor = 20, .50, .50, .85
    failures = list(metrics["class_quality"]["failed"])
    if not macro_floor <= metrics.get("macro_f1_supported", metrics["macro_f1"]) <= 1:
        failures.append("macro-F1")
    for label, score in metrics["per_class"].items():
        if score["support"] >= min_support and not .20 <= score["recall"] <= 1:
            failures.append(label)
    short = metrics["short_flow_web"]
    if short.get("max_seconds") != 3:
        failures.append("short-flow interval")
    for name, score in (("Web Attack", metrics["per_class"].get("Web Attack", {})),
                        ("short-flow Web Attack", short)):
        if (score.get("support", 0) < min_support or
                not precision_floor <= score.get("precision", 0) <= 1 or
                not recall_floor <= score.get("recall", 0) <= 1):
            failures.append(name)
    return {"passed": not failures, "failed": list(dict.fromkeys(failures)), "macro_f1_floor": macro_floor,
            "web_min_support": min_support, "web_precision_floor": precision_floor, "web_recall_floor": recall_floor}
