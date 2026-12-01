"""Loads the CIC-IDS2017 files and gets them ready for training."""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from ids_ml.flow_mapper import FlowMapper

LABEL_COLUMN = "Label"

# In the CSV files, these three attack names have a broken character where the dash should be.
# It shows up as "ï¿½" or "�" depending on how the file is read. We rewrite them with a normal
# dash so the names are the same on every computer.
_CLEAN_LABELS = (
    "Web Attack - Brute Force",
    "Web Attack - XSS",
    "Web Attack - Sql Injection",
)


def _key(label: str) -> str:
    """Keeps only lowercase letters and digits, so the broken dash is ignored when matching names."""
    return re.sub(r"[^a-z0-9]", "", label.lower())


_BY_KEY = {_key(name): name for name in _CLEAN_LABELS}


def tidy_label(label: str) -> str:
    """Removes extra spaces and fixes the three web attack names. Other labels are left alone."""
    label = str(label).strip()
    return _BY_KEY.get(_key(label), label)


@dataclass(frozen=True)
class LabelledFlows:
    """The cleaned data, plus counts of what was thrown away."""

    features: pd.DataFrame
    labels: pd.Series
    rows_read: int
    rows_without_label: int
    duplicates_removed: int

    @property
    def label_counts(self) -> dict[str, int]:
        return {str(name): int(count) for name, count in self.labels.value_counts().items()}


def row_hashes(features: pd.DataFrame, labels: pd.Series) -> np.ndarray:
    """Turns each row (its numbers and its label) into a single number, so copies are easy to spot."""
    # Hash the numbers and the label separately, then hash the two together, so each row
    # ends up as one number.
    combined = pd.DataFrame(
        {
            "features": pd.util.hash_pandas_object(features, index=False).to_numpy(),
            "label": pd.util.hash_pandas_object(
                pd.Series(np.asarray(labels, dtype=object)), index=False
            ).to_numpy(),
        }
    )
    return pd.util.hash_pandas_object(combined, index=False).to_numpy()


def fingerprint(features: pd.DataFrame, labels: pd.Series) -> str:
    """A short code for a set of rows. The same rows give the same code, in any order."""
    # Sort first, so the order of the rows does not change the code.
    ordered = np.sort(row_hashes(features, labels))
    return hashlib.sha256(ordered.tobytes()).hexdigest()[:16]


def load_cic2017(
    directory: str | Path,
    mapper: FlowMapper | None = None,
    drop_duplicates: bool = True,
    chunk_rows: int = 100_000,
) -> LabelledFlows:
    """Reads all the CSV files in a folder and returns the numbers (features) and the labels.

    The columns are lined up with the 76 the model uses. Rows with no label are dropped. Exact
    copies of a flow (same numbers, same label) are dropped too, so the same flow cannot end up
    in both the training set and the test set.

    The files are read in pieces of `chunk_rows` rows, and the numbers are stored in a smaller
    number type (float32), so all 2.8 million rows fit in memory.
    """
    directory = Path(directory)
    files = sorted(directory.rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No CSV files found under {directory}")
    mapper = mapper or FlowMapper()

    feature_parts: list[np.ndarray | None] = []
    label_parts: list[np.ndarray | None] = []
    hash_parts: list[np.ndarray] = []
    rows_read = 0
    rows_without_label = 0
    for path in files:
        # latin-1 can read any file without errors. The labels are fixed afterwards.
        chunks = pd.read_csv(path, encoding="latin-1", low_memory=False, chunksize=chunk_rows)
        for frame in chunks:
            frame.columns = [str(name).strip() for name in frame.columns]
            if LABEL_COLUMN not in frame.columns:
                raise ValueError(f"{path.name} has no {LABEL_COLUMN} column")
            rows_read += len(frame)

            # Take the label column out, and drop any row whose label is empty.
            labels = frame.pop(LABEL_COLUMN)
            has_label = labels.notna() & labels.astype(str).str.strip().ne("")
            rows_without_label += int((~has_label).sum())
            frame, labels = frame[has_label], labels[has_label].astype(str)
            if frame.empty:
                continue

            # Fix each different label once, not once per row, which is much faster.
            names = {raw: tidy_label(raw) for raw in labels.unique()}
            features = mapper.align_dataset(frame).astype(np.float32)
            labels = labels.map(names)
            # Remember a code for each row so exact copies can be found after all files are read.
            hash_parts.append(row_hashes(features, labels))
            feature_parts.append(features.to_numpy())
            label_parts.append(labels.to_numpy(dtype=object))

    # Find rows that are exact copies of an earlier row (same numbers and same label).
    # repeated[i] is True when row i is such a copy.
    hashes = np.concatenate(hash_parts) if hash_parts else np.empty(0, dtype=np.uint64)
    if drop_duplicates:
        repeated = pd.Series(hashes).duplicated().to_numpy()
    else:
        repeated = np.zeros(len(hashes), dtype=bool)
    duplicates_removed = int(repeated.sum())

    # Copy the rows we keep into one big array, one piece at a time, and free each piece after
    # it is copied. This avoids holding two full copies in memory.
    kept_total = len(hashes) - duplicates_removed
    matrix = np.empty((kept_total, len(mapper.feature_columns)), dtype=np.float32)
    label_values = np.empty(kept_total, dtype=object)
    offset = 0
    seen = 0
    for index in range(len(feature_parts)):
        chunk = feature_parts[index]
        keep = ~repeated[seen : seen + len(chunk)]
        kept = int(keep.sum())
        matrix[offset : offset + kept] = chunk[keep]
        label_values[offset : offset + kept] = label_parts[index][keep]
        offset += kept
        seen += len(chunk)
        feature_parts[index] = label_parts[index] = None

    features = pd.DataFrame(matrix, columns=list(mapper.feature_columns), copy=False)
    labels = pd.Series(label_values, name=LABEL_COLUMN)

    return LabelledFlows(features, labels, rows_read, rows_without_label, duplicates_removed)


@dataclass(frozen=True)
class DatasetSplit:
    """The training rows and the test rows, each with their labels."""

    train_features: pd.DataFrame
    train_labels: pd.Series
    test_features: pd.DataFrame
    test_labels: pd.Series


def stratified_split(
    features: pd.DataFrame,
    labels: pd.Series,
    test_size: float = 0.2,
    seed: int = 42,
) -> DatasetSplit:
    """Splits the data into train and test, with the same mix of attack types in both.

    The same seed on the same data always gives the same split.
    """
    if not 0 < test_size < 1:
        raise ValueError("test_size must be above 0 and below 1")
    # A class needs at least 2 rows, so one can go to train and one to test.
    counts = labels.value_counts()
    single = sorted(str(name) for name, count in counts.items() if count < 2)
    if single:
        raise ValueError(f"Cannot split, these classes have only one row: {', '.join(single)}")

    # stratify keeps each attack type's share the same in train and test. A plain random
    # split could leave a rare attack type out of one side.
    positions = np.arange(len(labels))
    train, test = train_test_split(
        positions, test_size=test_size, stratify=labels.to_numpy(), random_state=seed
    )
    # Sort so the rows stay in their original order.
    train, test = np.sort(train), np.sort(test)
    return DatasetSplit(
        features.iloc[train], labels.iloc[train], features.iloc[test], labels.iloc[test]
    )
