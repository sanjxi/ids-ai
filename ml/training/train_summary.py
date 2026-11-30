"""Train the classifier used by the basic manual form. Run from the project root."""
import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split

FIELDS = ["flow_duration", "fwd_pkts_count", "bwd_pkts_count", "total_bytes", "destination_port", "protocol"]
ARTIFACT = Path(__file__).resolve().parents[2] / "backend/models/summary_model.joblib"


def demo_data():
    rng = np.random.default_rng(772)
    # Sample overlapping traffic profiles. A TCP flood from one endpoint has one label.
    profiles = [
        ("BENIGN", (0.05, 60), (1, 180), (0, 150), (50, 1400), [22, 53, 80, 443, 8080], [6, 17]),
        ("BENIGN", (0.1, 10), (1, 40), (0, 40), (50, 160), [0], [1]),
        ("Brute Force", (0.2, 12), (12, 250), (1, 70), (65, 350), [21, 22, 3389], [6]),
        ("Port Scan", (0.005, 1.5), (1, 7), (0, 3), (40, 95), list(range(1, 1025)) + [8080], [6]),
        ("DoS", (0.05, 5), (600, 40000), (0, 90), (40, 500), [22, 53, 80, 443, 8080], [6]),
        ("UDP Flood", (0.05, 5), (600, 40000), (0, 90), (40, 500), [53, 123, 443, 5000], [17]),
        ("ICMP Flood", (0.05, 5), (600, 40000), (0, 90), (40, 500), [0], [1, 58]),
    ]
    frames = []
    for label, duration, forward, reverse, sizes, ports, protocols in profiles:
        n = 800
        fwd = rng.integers(forward[0], forward[1]+1, n)
        rev = rng.integers(reverse[0], reverse[1]+1, n)
        frames.append(pd.DataFrame(dict(zip(FIELDS, [
            rng.uniform(*duration, n), fwd, rev, (fwd + rev) * rng.integers(*sizes, n),
            rng.choice(ports, n), rng.choice(protocols, n),
        ]))).assign(label=label))
    return pd.concat(frames, ignore_index=True)


def train(dataset=None):
    data = pd.read_csv(dataset) if dataset else demo_data()
    x = data[FIELDS].apply(pd.to_numeric)
    y = data["label"].astype("string").str.strip()
    if not np.isfinite(x).all().all() or y.isna().any() or y.eq("").any() or y.nunique() < 2:
        raise ValueError("Training requires finite measurements and at least two named classes.")
    train_x, test_x, train_y, test_y = train_test_split(x, y, test_size=.25, stratify=y, random_state=94)
    model = RandomForestClassifier(n_estimators=80, min_samples_leaf=3, random_state=42).fit(train_x, train_y)
    predicted = model.predict(test_x)
    evaluation = dict(macro_f1=float(f1_score(test_y, predicted, average="macro")),
                      test_rows=len(test_y), dataset=Path(dataset).name if dataset else "Synthetic flow profiles")
    tmp = ARTIFACT.with_suffix(".tmp")
    joblib.dump(dict(model=model, fields=FIELDS, evaluation=evaluation), tmp)
    tmp.replace(ARTIFACT)
    print(evaluation)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", help="Labeled CSV with the six basic measurements and label")
    train(parser.parse_args().dataset)
