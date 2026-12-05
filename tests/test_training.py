from pathlib import Path
import sys

import pandas as pd
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ml.training.train_summary import split_by_class


def test_minority_labels_survive_holdout_and_partitions_are_disjoint():
    labels = pd.Series(["BENIGN"] * 100 + ["Port Scan"] * 2 + ["DoS"] * 3)
    train, test = split_by_class(labels)
    assert set(train).isdisjoint(test)
    assert sorted([*train, *test]) == list(range(len(labels)))
    assert set(labels.iloc[train]) == set(labels.iloc[test]) == set(labels)
    with pytest.raises(ValueError, match="two labeled examples"):
        split_by_class(pd.Series(["BENIGN", "BENIGN", "Other"]))
