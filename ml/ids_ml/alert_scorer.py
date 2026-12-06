"""Scores flows with the two models and decides whether each one becomes an alert."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from os import PathLike
from pathlib import Path
from typing import Any, Protocol

import joblib
import numpy as np
import pandas as pd

from ids_ml.flow_mapper import FeatureMappingError, FlowMapper
from ids_ml.severity import SeverityRules

KNOWN_ATTACK = "Known attack"
ANOMALY = "Anomaly"
BENIGN_LABEL = "BENIGN"  # the normal-traffic label in CIC-IDS2017

# The cut-off used when the caller gives none. The backend passes the workspace threshold
# (UC-SU-44), which sits inside the range the ML Engineer sets (UC-ML-12).
DEFAULT_THRESHOLD = 0.5

# How far below 0 an Isolation Forest score goes for the most extreme outliers. It maps to an
# anomaly confidence of 1.0. The trainer measures the real value and saves it with the detector;
# this one is only used for a detector that does not carry it.
DEFAULT_ANOMALY_EXTREME = 0.1

# The names of the two model files that ids_ml.train writes into the models folder.
CLASSIFIER_FILE = "classifier.joblib"
DETECTOR_FILE = "anomaly_detector.joblib"


class Classifier(Protocol):
    """What the scorer needs from the Random Forest."""

    classes_: Sequence[str]

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray: ...


class AnomalyDetector(Protocol):
    """What the scorer needs from the Isolation Forest."""

    def decision_function(self, X: pd.DataFrame) -> np.ndarray: ...


@dataclass(frozen=True)
class Detection:
    """One alert-worthy flow. `attack_category` is None for an anomaly."""

    detection_type: str
    attack_category: str | None
    confidence: float
    severity: str


class AlertScorer:
    """Decides, for each flow, whether it is a known attack, an anomaly, or nothing.

    1. The Random Forest gives the most likely class and its probability (the confidence).
       If the class is an attack and the confidence reaches the threshold, it is a known attack.
    2. Otherwise the Isolation Forest, trained on normal traffic only, checks whether the flow
       is unusual. If it is an outlier and its confidence reaches the threshold, it is an anomaly.
    3. Otherwise no alert is raised (the result is None).

    The Isolation Forest's decision function is below 0 for outliers. The anomaly confidence runs
    from 0.5 at that flagging point to 1.0 at the most extreme score (`anomaly_extreme`), so the
    same threshold works for known attacks and anomalies.

    The models arrive already trained, so this class only scores. MITRE details are not added
    here because the ML Engineer edits that mapping in the app; the backend looks it up from the
    category name.
    """

    def __init__(
        self,
        classifier: Classifier,
        anomaly_detector: AnomalyDetector,
        mapper: FlowMapper | None = None,
        severity_rules: SeverityRules | None = None,
        benign_label: str = BENIGN_LABEL,
        anomaly_extreme: float | None = None,
    ):
        self._classes = [str(name) for name in classifier.classes_]
        if benign_label not in self._classes:
            raise ValueError(f"The classifier has no '{benign_label}' class")
        self._classifier = classifier
        self._detector = anomaly_detector
        self._mapper = mapper or FlowMapper()
        self._rules = severity_rules or SeverityRules()
        self._benign = benign_label
        # Use the value saved with the detector, unless one is given.
        if anomaly_extreme is None:
            anomaly_extreme = getattr(anomaly_detector, "anomaly_extreme_", DEFAULT_ANOMALY_EXTREME)
        if anomaly_extreme <= 0:
            raise ValueError("anomaly_extreme must be above 0")
        self._extreme = float(anomaly_extreme)

    @classmethod
    def load(
        cls,
        classifier_path: str | PathLike,
        anomaly_detector_path: str | PathLike,
        **options: Any,
    ) -> "AlertScorer":
        """Build a scorer from two models saved with joblib."""
        return cls(joblib.load(classifier_path), joblib.load(anomaly_detector_path), **options)

    @classmethod
    def load_from_folder(cls, models_dir: str | PathLike, **options: Any) -> "AlertScorer":
        """Build a scorer from the folder that ids_ml.train writes the two models to."""
        folder = Path(models_dir)
        return cls.load(folder / CLASSIFIER_FILE, folder / DETECTOR_FILE, **options)

    def score_flow(
        self, flow: Mapping[str, Any], threshold: float = DEFAULT_THRESHOLD
    ) -> Detection | None:
        """One flow as the sensor sends it (docs/formats.md section 1), or None for no alert."""
        return self.score_flows([flow], threshold)[0]

    def score_flows(
        self, flows: Sequence[Mapping[str, Any]], threshold: float = DEFAULT_THRESHOLD
    ) -> list[Detection | None]:
        """Flows as the sensor sends them, one result per flow in the same order.

        Only each flow's `features` are used. The sensor already gave them the model's column
        names and units (through FlowMapper), so nothing is mapped again here. A flow whose
        features lack a column the model needs raises FeatureMappingError.
        """
        columns = self._mapper.feature_columns
        features = pd.DataFrame([flow.get("features") or {} for flow in flows]).reindex(
            columns=columns
        )
        incomplete = [name for name in columns if features[name].isna().any()]
        if incomplete:
            raise FeatureMappingError(incomplete)
        return self.score_features(features, threshold)

    def score_row(
        self, raw: Mapping[str, Any], threshold: float = DEFAULT_THRESHOLD
    ) -> Detection | None:
        """One live flow (cicflowmeter columns) to a Detection, or None for no alert."""
        return self.score_frame(pd.DataFrame([dict(raw)]), threshold)[0]

    def score_frame(
        self, raw: pd.DataFrame, threshold: float = DEFAULT_THRESHOLD
    ) -> list[Detection | None]:
        """Live flows (cicflowmeter columns), one result per row in the same order."""
        return self.score_features(self._mapper.map_frame(raw), threshold)

    def score_features(
        self, features: pd.DataFrame, threshold: float = DEFAULT_THRESHOLD
    ) -> list[Detection | None]:
        """Flows that are already mapped to the model features (extra columns are ignored)."""
        if not 0 < threshold <= 1:
            raise ValueError("threshold must be above 0 and at most 1")
        columns = self._mapper.feature_columns
        missing = [name for name in columns if name not in features.columns]
        if missing:
            raise FeatureMappingError(missing)
        if features.empty:
            return []

        data = features[columns]
        probabilities = np.asarray(self._classifier.predict_proba(data))
        best = probabilities.argmax(axis=1)
        confidence = probabilities.max(axis=1)
        decision = np.asarray(self._detector.decision_function(data))
        return [
            self._decide(self._classes[index], float(sure), float(score), threshold)
            for index, sure, score in zip(best, confidence, decision)
        ]

    def _decide(
        self, label: str, confidence: float, decision: float, threshold: float
    ) -> Detection | None:
        """The result for one flow, given both models' answers (None means no alert)."""
        # The Random Forest is asked first, so a known attack is never reported as an anomaly.
        if label != self._benign and confidence >= threshold:
            return Detection(KNOWN_ATTACK, label, confidence, self._rules.rate(label, confidence))
        if decision < 0:
            # A straight line: decision 0 gives 0.5, and the most extreme score gives 1.0.
            anomaly_confidence = 0.5 + 0.5 * min(-decision / self._extreme, 1.0)
            if anomaly_confidence >= threshold:
                severity = self._rules.rate(None, anomaly_confidence)
                return Detection(ANOMALY, None, anomaly_confidence, severity)
        return None
