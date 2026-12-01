"""Turns raw flow columns into the feature vector the model was trained on.

A "flow" is one network connection, summed up as numbers: how long it lasted, how many packets
and bytes each side sent, and so on. The live sensor and the public dataset (CIC-IDS2017) name
and measure these numbers in slightly different ways, so this file converts both into one
shared layout. That way a model trained on the dataset can score live traffic.
"""

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

import numpy as np
import pandas as pd

from ids_ml.features import COLUMN_SPECS, DATASET_DROP_COLUMNS, ColumnSpec


class FeatureMappingError(ValueError):
    """Raised when the input is missing columns the model needs.

    The names of the missing columns are kept in `missing`, so the caller can show them.
    """

    def __init__(self, missing: Sequence[str]):
        self.missing = list(missing)
        super().__init__(f"Missing columns: {', '.join(self.missing)}")


class FlowMapper:
    """Maps cicflowmeter output, or CIC-IDS2017 CSV data, to one shared feature layout.

    Live flows and training data both end up with the same column names, order and units,
    so a model trained on the dataset can score live traffic.

    Infinite and missing values become 0.0 on both paths. A rate such as "bytes per second"
    divides by the flow's duration, so a flow with no duration gives infinity or "not a number".
    cicflowmeter itself reports 0 in that case, and JSON (the format the sensor sends) cannot
    carry inf or NaN, so 0.0 keeps the live and training data consistent.
    """

    def __init__(self, specs: Iterable[ColumnSpec] = COLUMN_SPECS):
        # `specs` is the table that says which column becomes which (see features.py).
        # It is stored as a tuple so it cannot be changed by accident later.
        self._specs = tuple(specs)

    @property
    def feature_columns(self) -> list[str]:
        """Names of the model's inputs, in the fixed order the model expects."""
        return [spec.target for spec in self._specs]

    def missing_columns(self, columns: Iterable[str]) -> list[str]:
        """Source columns the mapper needs that are not in `columns`."""
        present = set(columns)
        return [spec.source for spec in self._specs if spec.source not in present]

    def map_frame(self, raw: pd.DataFrame) -> pd.DataFrame:
        """Live flows (one row each, cicflowmeter columns) to model features."""
        # Step 1: refuse the whole batch if any needed column is missing, rather than
        # scoring flows with incomplete data.
        missing = self.missing_columns(raw.columns)
        if missing:
            raise FeatureMappingError(missing)

        # Step 2: build the output one column at a time, in the model's column order.
        # Each column is renamed to its dataset name and multiplied by its scale
        # (for example seconds x 1,000,000 = microseconds).
        out = pd.DataFrame(index=raw.index)
        for spec in self._specs:
            out[spec.target] = pd.to_numeric(raw[spec.source], errors="raise") * spec.scale

        # Step 3: replace infinite and missing values with 0.0.
        return self._clean(out)

    def map_row(self, raw: Mapping[str, Any]) -> dict[str, float]:
        """One live flow to a dict ready for the `features` field of POST /api/flows."""
        # Put the single flow into a one-row table so it goes through exactly the same
        # steps as a batch.
        frame = self.map_frame(pd.DataFrame([dict(raw)]))
        return {name: float(value) for name, value in frame.iloc[0].items()}

    def align_dataset(self, frame: pd.DataFrame) -> pd.DataFrame:
        """A CIC-IDS2017 CSV frame to model features, without the label column.

        Keep the "Label" column aside before calling this if you need it.
        """
        # Step 1: some CSV headers have a stray space at the start (" Flow Duration"),
        # so trim every column name.
        frame = frame.rename(columns=lambda name: str(name).strip())

        # Step 2: drop the two columns the model must not use (see features.py).
        # errors="ignore" means no error if one of them is not there.
        frame = frame.drop(columns=list(DATASET_DROP_COLUMNS), errors="ignore")

        # Step 3: the dataset already uses the model's column names and units, so no
        # renaming or scaling is needed. Only check that every wanted column is present.
        wanted = self.feature_columns
        missing = [name for name in wanted if name not in frame.columns]
        if missing:
            raise FeatureMappingError(missing)

        # Step 4: keep only the wanted columns, in the model's order, as numbers.
        out = frame[wanted].apply(pd.to_numeric, errors="raise")
        return self._clean(out)

    @staticmethod
    def _clean(frame: pd.DataFrame) -> pd.DataFrame:
        """Replaces infinite and missing values with 0.0 and makes every value a float."""
        # inf and -inf become "not a number" first, so one fillna call handles both cases.
        return frame.replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(float)
