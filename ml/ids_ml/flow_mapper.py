"""Turns raw flow columns into the feature vector the model was trained on."""

from collections.abc import Iterable, Mapping, Sequence
from typing import Any

import numpy as np
import pandas as pd

from ids_ml.features import COLUMN_SPECS, DATASET_DROP_COLUMNS, ColumnSpec


class FeatureMappingError(ValueError):
    """Raised when the input is missing columns the model needs."""

    def __init__(self, missing: Sequence[str]):
        self.missing = list(missing)
        super().__init__(f"Missing columns: {', '.join(self.missing)}")


class FlowMapper:
    """Maps cicflowmeter output, or CIC-IDS2017 CSV data, to one shared feature layout.

    Live flows and training data both end up with the same column names, order and units,
    so a model trained on the dataset can score live traffic. Infinite and missing values
    become 0.0 on both paths: cicflowmeter itself reports 0 when a flow has no duration,
    and JSON cannot carry inf or NaN.
    """

    def __init__(self, specs: Iterable[ColumnSpec] = COLUMN_SPECS):
        self._specs = tuple(specs)

    @property
    def feature_columns(self) -> list[str]:
        """The model's input names, in the order the model expects."""
        return [spec.target for spec in self._specs]

    def missing_columns(self, columns: Iterable[str]) -> list[str]:
        """Source columns the mapper needs that are not in `columns`."""
        present = set(columns)
        return [spec.source for spec in self._specs if spec.source not in present]

    def map_frame(self, raw: pd.DataFrame) -> pd.DataFrame:
        """Live flows (one row each, cicflowmeter columns) to model features."""
        missing = self.missing_columns(raw.columns)
        if missing:
            raise FeatureMappingError(missing)

        out = pd.DataFrame(index=raw.index)
        # Rename to the dataset names and convert units (seconds to microseconds).
        for spec in self._specs:
            out[spec.target] = pd.to_numeric(raw[spec.source], errors="raise") * spec.scale
        return self._clean(out)

    def map_row(self, raw: Mapping[str, Any]) -> dict[str, float]:
        """One live flow to a dict ready for the `features` field of POST /api/flows."""
        frame = self.map_frame(pd.DataFrame([dict(raw)]))
        return {name: float(value) for name, value in frame.iloc[0].items()}

    def align_dataset(self, frame: pd.DataFrame) -> pd.DataFrame:
        """A CIC-IDS2017 CSV frame to model features, without the label column.

        Keep the "Label" column aside before calling this if you need it.
        """
        # Some CSV headers start with a space (" Flow Duration"), so strip the names.
        frame = frame.rename(columns=lambda name: str(name).strip())
        frame = frame.drop(columns=list(DATASET_DROP_COLUMNS), errors="ignore")

        wanted = self.feature_columns
        missing = [name for name in wanted if name not in frame.columns]
        if missing:
            raise FeatureMappingError(missing)

        out = frame[wanted].apply(pd.to_numeric, errors="raise")
        return self._clean(out)

    @staticmethod
    def _clean(frame: pd.DataFrame) -> pd.DataFrame:
        """Infinite and missing values become 0.0 (see the class docstring)."""
        return frame.replace([np.inf, -np.inf], np.nan).fillna(0.0).astype(float)
