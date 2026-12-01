"""Helpers that build tiny fake CIC-IDS2017 files for the tests."""

import numpy as np
import pandas as pd
import pytest

from ids_ml import FEATURE_COLUMNS


@pytest.fixture
def make_frame():
    """Builds a fake dataset table that looks like the real CSV (padded headers, port, label).

    Each class sits in its own region of the number space, so a model can tell them apart.
    """

    def build(counts, seed=0):
        rng = np.random.default_rng(seed)
        parts = []
        for position, (label, rows) in enumerate(counts.items()):
            values = rng.normal(loc=position * 10.0, scale=1.0, size=(rows, len(FEATURE_COLUMNS)))
            part = pd.DataFrame(values, columns=[f" {name}" for name in FEATURE_COLUMNS])
            part[" Destination Port"] = 80
            part[" Fwd Header Length.1"] = 1.0
            part[" Label"] = label
            parts.append(part)
        return pd.concat(parts, ignore_index=True)

    return build


@pytest.fixture
def write_cic_csv(make_frame):
    """Write a fake CIC-IDS2017 CSV. Returns the path."""

    def write(path, counts, seed=0, encoding="utf-8"):
        make_frame(counts, seed).to_csv(path, index=False, encoding=encoding)
        return path

    return write
