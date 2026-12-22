from collections import OrderedDict
from math import sqrt
from statistics import fmean


class FlowExtractor:
    """Group both directions of a conversation by endpoint pair and infer the initiating endpoint."""

    MAX_FLOWS = 10_000
    IDLE_TIMEOUT = 120.0

    @classmethod
    def extract_flows(cls, parsed_packets, *, history=None):
        active = {}
        sessions = []
        for pkt in parsed_packets:
            src = (pkt["src_ip"], pkt["src_port"])
            dst = (pkt["dst_ip"], pkt["dst_port"])
            key = (min(src, dst), max(src, dst), pkt["protocol_num"])
            session = active.get(key)
            ts, flags = pkt["timestamp"], pkt["flags"]
            # Retain TCP retransmissions. A SYN after a closed session starts a new one.
            if (session is None or ts - session["last"] > cls.IDLE_TIMEOUT or
                    (session["closed"] and flags["syn"] and not flags["ack"])):
                if len(sessions) >= cls.MAX_FLOWS:
                    raise ValueError(f"Capture exceeds the {cls.MAX_FLOWS:,}-flow analysis limit.")
                # Without a handshake, treat the lower TCP/UDP port as the service.
                server_first = pkt["protocol_num"] in (6, 17) and src[1] < dst[1]
                initiator, responder = (dst, src) if server_first else (src, dst)
                session = {
                    "source": initiator, "destination": responder, "saw_syn": False, "protocol": pkt["protocol"],
                    "protocol_num": pkt["protocol_num"], "first": ts, "last": ts,
                    "closed": False, "times": [], "forward": [], "backward": [],
                    "first_tcp_window": pkt.get("tcp_window"),
                    "payloads": {}, "has_payload_lengths": True,
                    "flags": dict.fromkeys(flags, 0)
                }
                if history is not None and pkt["protocol_num"] == 6:
                    session["window_headers"] = []
                sessions.append(session)
                active[key] = session
            if pkt["protocol_num"] == 6 and flags["syn"] and not flags["ack"] and not session["saw_syn"]:
                session["saw_syn"] = True
                if src != session["source"]:
                    session["source"], session["destination"] = src, dst
                    session["forward"], session["backward"] = session["backward"], session["forward"]
            if "window_headers" in session:
                session["window_headers"].append(pkt)
            session["last"] = max(ts, session["last"])
            session["first"] = min(ts, session["first"])
            session["closed"] |= bool(flags["fin"] or flags["rst"])
            if "payload_length" in pkt:
                session["payloads"].setdefault(src, []).append((ts, pkt["payload_length"]))
            else:
                session["has_payload_lengths"] = False
            session["times"].append(ts)
            direction = "forward" if src == session["source"] else "backward"
            session[direction].append(pkt["length"])
            for name, count in flags.items():
                session["flags"][name] += count

        flows = []
        for session in sessions:
            flow = cls._features(session)
            if "window_headers" in session:
                context = history.observe(session)
                if context:
                    flow["capture_context"] = context
            flows.append(flow)
        return flows

    @staticmethod
    def _features(session):
        forward, backward = session["forward"], session["backward"]
        sizes = forward + backward
        duration = session["last"] - session["first"]
        times = sorted(session["times"])
        intervals = [end - start for start, end in zip(times, times[1:], strict=False)]

        def stats(values):
            if not values:
                return 0.0, 0.0
            mean = fmean(values)
            return mean, sqrt(fmean((value - mean) ** 2 for value in values))

        mean, std = stats(sizes)
        fwd_mean, fwd_std = stats(forward)
        bwd_mean, bwd_std = stats(backward)
        iat_mean, iat_std = stats(intervals)
        byte_count = sum(sizes)
        payload_features = {}
        if session["has_payload_lengths"]:
            for prefix, endpoint in (("fwd", session["source"]), ("bwd", session["destination"])):
                observations = session["payloads"].get(endpoint, [])
                timestamps = [point[0] for point in observations]
                lengths = [point[1] for point in observations]
                # CIC uses sample standard deviation, zero for an empty/singleton direction.
                _, population_std = stats(lengths)
                n = len(lengths)
                payload_features.update({
                    prefix + "_payload_bytes": sum(lengths),
                    prefix + "_payload_max": max(lengths, default=0),
                    prefix + "_payload_min": min(lengths, default=0),
                    prefix + "_payload_std": population_std * sqrt(n / (n - 1)) if n > 1 else 0.0,
                    prefix + "_span": round(max(timestamps) - min(timestamps), 6) if timestamps else 0.0,
                })
            if session["first_tcp_window"] is not None:
                payload_features["first_tcp_window"] = session["first_tcp_window"]
            payload_features.update({
                "payload_bytes": payload_features["fwd_payload_bytes"] + payload_features["bwd_payload_bytes"],
                "max_payload_bytes": max(payload_features["fwd_payload_max"], payload_features["bwd_payload_max"]),
                "gap_max": round(max(intervals, default=0), 6), "gap_min": round(min(intervals, default=0), 6),
            })
        return {
            "source_ip": session["source"][0], "source_port": session["source"][1],
            "destination_ip": session["destination"][0], "destination_port": session["destination"][1],
            "protocol": session["protocol"], "protocol_num": session["protocol_num"],
            "start_time": session["first"], "flow_duration": duration,
            "fwd_pkts_count": len(forward), "bwd_pkts_count": len(backward), "total_bytes": byte_count,
            "packet_rate": len(sizes) / duration if duration else 0.0,
            "bytes_per_sec": byte_count / duration if duration else 0.0,
            "avg_pkt_size": mean, "min_pkt_size": min(sizes), "max_pkt_size": max(sizes),
            "std_pkt_size": std, "fwd_pkt_len_mean": fwd_mean, "fwd_pkt_len_std": fwd_std,
            "bwd_pkt_len_mean": bwd_mean, "bwd_pkt_len_std": bwd_std,
            "flow_iat_mean": iat_mean, "flow_iat_std": iat_std,
            **payload_features,
            **{f"{name}_flag_cnt": count for name, count in session["flags"].items()}
        }


class LiveFlowHistory:
    """Bounded per-monitor TCP history for inference across dashboard updates."""

    MAX_HEADERS = 8192
    MAX_PER_FLOW = 1024
    MAX_SECONDS = 15

    def __init__(self):
        self._recent = OrderedDict()
        self._count = 0

    def observe(self, session):
        key = tuple(sorted((session["source"], session["destination"])))
        previous = self._recent.pop(key, [])
        self._count -= len(previous)
        cutoff = session["last"] - self.MAX_SECONDS
        while self._recent and next(iter(self._recent.values()))[-1]["timestamp"] < cutoff:
            _, expired = self._recent.popitem(last=False)
            self._count -= len(expired)
        if session["saw_syn"]:
            previous = []
        else:
            previous = [header for header in previous if header["timestamp"] >= cutoff]
        headers = previous + session["window_headers"]
        if len(headers) > self.MAX_PER_FLOW:
            return None
        # FIN/RST can finish a multi-window observation, but never seed the next one.
        if not session["closed"]:
            self._recent[key] = headers
            self._count += len(headers)
            while self._count > self.MAX_HEADERS:
                _, expired = self._recent.popitem(last=False)
                self._count -= len(expired)
        if previous:
            return FlowExtractor.extract_flows(headers)[-1]
        return None
