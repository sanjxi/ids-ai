"""Prepare original GeneratedLabelledFlows CSVs or their Parquet equivalents."""
import argparse
import hashlib
from ipaddress import ip_address
from pathlib import Path

import numpy as np
import pandas as pd

if __package__:
    from .train import FEATURE_COLUMNS
else:
    from train import FEATURE_COLUMNS


COLUMNS = {
    "Flow Duration": "flow_duration", "Total Fwd Packets": "fwd_pkts_count",
    "Total Backward Packets": "bwd_pkts_count", "Flow Packets/s": "packet_rate",
    "Flow Bytes/s": "bytes_per_sec", "Packet Length Mean": "avg_pkt_size",
    "Min Packet Length": "min_pkt_size", "Max Packet Length": "max_pkt_size",
    "Packet Length Std": "std_pkt_size", "Fwd Packet Length Mean": "fwd_pkt_len_mean",
    "Fwd Packet Length Std": "fwd_pkt_len_std", "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Bwd Packet Length Std": "bwd_pkt_len_std", "SYN Flag Count": "syn_flag_cnt",
    "ACK Flag Count": "ack_flag_cnt", "FIN Flag Count": "fin_flag_cnt",
    "RST Flag Count": "rst_flag_cnt", "PSH Flag Count": "psh_flag_cnt",
    "Source Port": "source_port", "Destination Port": "destination_port",
    "Protocol": "protocol", "Flow IAT Mean": "flow_iat_mean", "Flow IAT Std": "flow_iat_std",
}
BYTE_COLUMNS = ["Total Length of Fwd Packets", "Total Length of Bwd Packets"]
CAPTURE_COLUMNS = {
    "Init_Win_bytes_forward": "first_tcp_window",
    "Total Length of Fwd Packets": "fwd_payload_bytes",
    "Total Length of Bwd Packets": "bwd_payload_bytes",
    "Fwd Packet Length Max": "fwd_payload_max", "Bwd Packet Length Max": "bwd_payload_max",
    "Fwd Packet Length Min": "fwd_payload_min", "Bwd Packet Length Min": "bwd_payload_min",
    "Fwd Packet Length Std": "fwd_payload_std", "Bwd Packet Length Std": "bwd_payload_std",
    "Fwd IAT Total": "fwd_span", "Bwd IAT Total": "bwd_span",
    "Flow IAT Max": "gap_max", "Flow IAT Min": "gap_min",
}
LABELS = {"benign": "BENIGN", "bot": "Botnet", "ddos": "DDoS", "portscan": "Port Scan",
          "ftp-patator": "Brute Force", "ssh-patator": "Brute Force",
          "infiltration": "Infiltration", "heartbleed": "Other"}


def measurement_columns(capture_v2):
    columns = [*COLUMNS, *BYTE_COLUMNS]
    if capture_v2:
        columns.extend(CAPTURE_COLUMNS)
    return list(dict.fromkeys(columns))


def map_rows(raw, split_by="source", capture_v2=False):
    raw = raw.rename(columns=lambda c: c.strip().lstrip("\ufeff").strip())
    required = set(COLUMNS) | set(BYTE_COLUMNS) | {"Source IP", "Label"}
    if capture_v2:
        required.update(CAPTURE_COLUMNS)
    if split_by == "time":
        required.add("Timestamp")
    if missing := required.difference(raw.columns):
        raise ValueError(f"Missing labeled-flow columns: {sorted(missing)}")
    numbers = raw[measurement_columns(capture_v2)].apply(pd.to_numeric, errors="coerce")
    out = numbers[list(COLUMNS)].rename(columns=COLUMNS).copy()
    out["total_bytes"] = numbers[BYTE_COLUMNS].sum(axis=1, skipna=False)
    for field in ("flow_duration", "flow_iat_mean", "flow_iat_std"):
        out[field] /= 1_000_000
    if capture_v2:
        extra = numbers[list(CAPTURE_COLUMNS)].rename(columns=CAPTURE_COLUMNS).copy()
        for field in ("fwd_span", "bwd_span", "gap_max", "gap_min"):
            extra[field] /= 1_000_000
        extra.loc[out.protocol != 6, "first_tcp_window"] = 0
        out = out.join(extra)
        out = out.loc[(extra >= 0).all(axis=1)]
    labels = raw.loc[out.index, "Label"].astype("string").str.strip().str.lower()
    out["label"] = labels.map(LABELS)
    out.loc[labels.str.startswith("dos ", na=False), "label"] = "DoS"
    out.loc[labels.str.startswith("web attack", na=False), "label"] = "Web Attack"
    if unknown := sorted(set(labels[out.label.isna()].dropna()) - {"", "label"}):
        raise ValueError(f"Unknown CIC-IDS2017 labels: {unknown}")
    out["source_ip"] = raw["Source IP"].astype("string").str.strip().replace("", pd.NA)
    if split_by == "time":
        times = raw["Timestamp"]
        if not pd.api.types.is_datetime64_any_dtype(times):
            times = pd.to_datetime(times, format="mixed", dayfirst=True, errors="coerce")
        window = times.dt.floor("5min")
        # Purge flows spanning windows so no observation extends into another split.
        durations = pd.to_timedelta(out.flow_duration.where(out.flow_duration.between(0, 300)), unit="s")
        out["window"] = window.where((times + durations) < window + pd.Timedelta(minutes=5))
    return out.replace([np.inf, -np.inf], np.nan).dropna().loc[
        lambda x: (x[FEATURE_COLUMNS] >= 0).all(axis=1)]


def partition(key):
    # Stable across files, chunks, input order and Python processes.
    bucket = int.from_bytes(hashlib.sha256(key).digest()[:4], "big") % 100
    return "train" if bucket < 60 else "validation" if bucket < 80 else "test"


def assign_partitions(rows, split_by):
    if split_by == "time":
        groups = rows.window
        assignments = {t: partition(pd.Timestamp(t).isoformat().encode()) for t in groups.unique()}
    else:
        groups = rows.source_ip
        assignments = {ip: partition(ip_address(ip).packed) for ip in groups.unique()}
    return groups.map(assignments)


def prepare(paths, fraction=1.0, seed=42, split_by="source", enrich_training=False, capture_v2=False):
    if not 0 < fraction <= 1:
        raise ValueError("fraction must be in (0, 1]")
    rng = np.random.default_rng(seed)
    columns = measurement_columns(capture_v2) + ["Source IP", "Label"]
    if split_by == "time":
        columns.append("Timestamp")
    frames = []
    additional_train = []
    for path in sorted(map(Path, paths)):
        if path.suffix.lower() == ".parquet":
            import pyarrow.parquet as pq
            batches = (b.to_pandas() for b in pq.ParquetFile(path).iter_batches(
                batch_size=50000, columns=columns))
        else:
            batches = pd.read_csv(path, chunksize=50000, encoding="utf-8-sig", encoding_errors="replace",
                                  low_memory=False)
        for batch in batches:
            if capture_v2:
                # Sample only the training partition. Rare, short web flows need a full holdout.
                mapped = map_rows(batch, split_by, capture_v2=True)
                keep = assign_partitions(mapped, split_by) != "train"
                keep |= rng.random(len(mapped)) < fraction
                if enrich_training:
                    keep |= mapped.label.isin(["Web Attack", "Botnet", "Infiltration", "Other", "Brute Force"])
                frames.append(mapped.loc[keep])
                continue
            if fraction < 1:
                selected = rng.random(len(batch)) < fraction
                if enrich_training:
                    # Recover rare attack families only inside training groups.
                    label = batch.columns[batch.columns.str.strip().str.lower() == "label"][0]
                    scarce = batch[label].astype("string").str.strip().str.lower().str.startswith(
                        ("web attack", "bot", "infiltration", "heartbleed", "ftp-patator", "ssh-patator"), na=False)
                    extra = map_rows(batch.loc[~selected & scarce], split_by, capture_v2)
                    extra = extra.loc[assign_partitions(extra, split_by) == "train"]
                    additional_train.append(extra)
                batch = batch.loc[selected]
            frames.append(map_rows(batch, split_by, capture_v2))
    # The original sample wins every duplicate tie, including held-out examples.
    flows = pd.concat(frames + additional_train, ignore_index=True).drop_duplicates(subset=FEATURE_COLUMNS).copy()
    flows["split"] = assign_partitions(flows, split_by)
    flows["split_method"] = "CIC-IDS2017 grouped by " + ("five-minute window" if split_by == "time" else "source IP")
    flows["feature_contract"] = "cic-payload-v2" if capture_v2 else "cic-payload-v1"
    return flows[[*FEATURE_COLUMNS, *(CAPTURE_COLUMNS.values() if capture_v2 else []), "label", "split", "split_method", "feature_contract"]]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path, nargs="+")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--fraction", type=float, default=1.0, help="Row sample fraction (training only with --capture-v2)")
    parser.add_argument("--split-by", choices=["source", "time"], default="source")
    parser.add_argument("--enrich-training", action="store_true", help="Keep rare attack families from training groups at full sampling density")
    parser.add_argument("--capture-v2", action="store_true", help="Include directional transport payload and timing measurements for live capture")
    args = parser.parse_args()
    paths = [f for p in args.inputs for f in (sorted(p.glob("*.csv")) + sorted(p.glob("*.parquet"))
                                               if p.is_dir() else [p]) if f.resolve() != args.output.resolve()]
    if not paths:
        parser.error("Supply labeled flow CSVs, Parquets or their directory")
    result = prepare(paths, args.fraction, split_by=args.split_by, enrich_training=args.enrich_training, capture_v2=args.capture_v2)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    result.to_csv(args.output, index=False)
    print(pd.crosstab(result.label, result.split))
