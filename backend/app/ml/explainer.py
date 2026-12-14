class NIDSExplainer:
    """Describe supplied flow measurements. These are observations and classifier context."""

    @staticmethod
    def generate_explanation(prediction, confidence, features, detection_method="model"):
        forward = int(features.get("fwd_pkts_count", 0))
        backward = int(features.get("bwd_pkts_count", 0))
        duration = float(features.get("flow_duration", 0))
        byte_count = int(features.get("total_bytes", 0))
        indicators = [
            f"{forward} forward and {backward} reverse packets, {byte_count:,} bytes over {duration:.6g} s."
        ]
        if duration > 0:
            indicators.append(f"Packet rate: {float(features.get('packet_rate', 0)):.2f} packets/s.")
        else:
            indicators.append("No elapsed interval was available to measure a packet rate.")
        if features.get("protocol") == 6:
            flags = [f"{features[key]} {name}" for name in ("SYN", "ACK", "RST", "FIN", "PSH")
                     if (key := name.lower() + "_flag_cnt") in features]
            if flags:
                indicators.append("TCP flag counts: " + ", ".join(flags) + ".")
        if detection_method == "heuristic":
            if prediction == "SYN burst":
                indicators.append("Most packets in this high-rate, predominantly forward TCP flow carried SYN. No ACK was observed.")
            elif prediction in {"UDP Flood", "ICMP Flood", "DoS"}:
                indicators.append(f"The {prediction} rule matched the protocol, high packet rate and predominantly forward traffic.")
        else:
            indicators.append(f"The classifier assigned the label {prediction}.")
        return indicators
