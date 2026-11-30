from math import sqrt
from statistics import fmean


class FlowExtractor:
    """Group both directions of a conversation using its first observed endpoint pair."""

    MAX_FLOWS = 10_000
    IDLE_TIMEOUT = 120.0

    @classmethod
    def extract_flows(cls, parsed_packets):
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
                session = {
                    "source": src, "destination": dst, "protocol": pkt["protocol"],
                    "protocol_num": pkt["protocol_num"], "first": ts, "last": ts,
                    "closed": False, "times": [], "forward": [], "backward": [],
                    "flags": dict.fromkeys(flags, 0)
                }
                sessions.append(session)
                active[key] = session
            session["last"] = max(ts, session["last"])
            session["first"] = min(ts, session["first"])
            session["closed"] |= bool(flags["fin"] or flags["rst"])
            session["times"].append(ts)
            direction = "forward" if src == session["source"] else "backward"
            session[direction].append(pkt["length"])
            for name, count in flags.items():
                session["flags"][name] += count

        return [cls._features(session) for session in sessions]

    @staticmethod
    def _features(session):
        forward, backward = session["forward"], session["backward"]
        sizes = forward + backward
        duration = session["last"] - session["first"]
        times = sorted(session["times"])
        intervals = [end - start for start, end in zip(times, times[1:])]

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
            **{f"{name}_flag_cnt": count for name, count in session["flags"].items()}
        }
