"""Scores flows with the two models and decides whether each one becomes an alert."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from os import PathLike
from typing import Any, Protocol

import joblib
import numpy as np
import pandas as pd

from ids_ml.flow_mapper import FeatureMappingError, FlowMapper
from ids_ml.severity import SeverityRules

# The two kinds of alert. Analysts see these words as the detection type.
KNOWN_ATTACK = "Known attack"
ANOMALY = "Anomaly"
BENIGN_LABEL = "BENIGN"  # the normal-traffic label in CIC-IDS2017

# The confidence a flow must reach before it becomes an alert, used when the caller gives none.
# The backend passes the workspace threshold (UC-SU-44), which sits inside the range the
# ML Engineer sets (UC-ML-12). Raising it gives fewer, more certain alerts.
DEFAULT_THRESHOLD = 0.5


# A Protocol lists the methods an object must have, without saying what the object is.
# Any model with these methods works, so the tests can use small fake models instead of
# training real ones.
class Classifier(Protocol):
    """What the scorer needs from the Random Forest (the model for known attacks).

    `classes_` is the list of class names (BENIGN and the attack names). `predict_proba`
    returns, for every flow, one probability per class.
    """

    classes_: Sequence[str]

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray: ...


class AnomalyDetector(Protocol):
    """What the scorer needs from the Isolation Forest (the model for unusual traffic).

    `decision_function` returns one number per flow: below 0 means the flow looks unusual,
    and the lower the number, the more unusual it is.
    """

    def decision_function(self, X: pd.DataFrame) -> np.ndarray: ...


@dataclass(frozen=True)
class Detection:
    """One flow that should raise an alert.

    `detection_type` is "Known attack" or "Anomaly". `attack_category` is the attack name,
    or None for an anomaly (it matches no known attack). `confidence` is between 0 and 1,
    and `severity` is "Low", "Medium", "High" or "Critical".
    """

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

    The Isolation Forest's decision function is below 0 for outliers. The anomaly confidence is
    0.5 minus that value, kept between 0 and 1, so the further out the flow is, the higher it is.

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
    ):
        # Check the Random Forest knows the normal-traffic class. Without it, the scorer
        # could not tell a normal flow from an attack.
        self._classes = [str(name) for name in classifier.classes_]
        if benign_label not in self._classes:
            raise ValueError(f"The classifier has no '{benign_label}' class")
        self._classifier = classifier
        self._detector = anomaly_detector
        self._mapper = mapper or FlowMapper()
        self._rules = severity_rules or SeverityRules()
        self._benign = benign_label

    @classmethod
    def load(
        cls,
        classifier_path: str | PathLike,
        anomaly_detector_path: str | PathLike,
        **options: Any,
    ) -> "AlertScorer":
        """Build a scorer from two models saved with joblib."""
        return cls(joblib.load(classifier_path), joblib.load(anomaly_detector_path), **options)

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
        # Step 1: check the inputs, so a mistake fails here with a clear message.
        if not 0 < threshold <= 1:
            raise ValueError("threshold must be above 0 and at most 1")
        columns = self._mapper.feature_columns
        missing = [name for name in columns if name not in features.columns]
        if missing:
            raise FeatureMappingError(missing)
        if features.empty:
            return []

        # Step 2: keep only the model's columns, in the order the model expects.
        data = features[columns]

        # Step 3: ask the Random Forest. `probabilities` has one row per flow and one column
        # per class. For each flow, `best` is the position of the most likely class and
        # `confidence` is that class's probability.
        probabilities = np.asarray(self._classifier.predict_proba(data))
        best = probabilities.argmax(axis=1)
        confidence = probabilities.max(axis=1)

        # Step 4: ask the Isolation Forest how unusual each flow is.
        decision = np.asarray(self._detector.decision_function(data))

        # Step 5: decide, flow by flow, whether this becomes an alert.
        return [
            self._decide(self._classes[index], float(sure), float(score), threshold)
            for index, sure, score in zip(best, confidence, decision)
        ]

    def _decide(
        self, label: str, confidence: float, decision: float, threshold: float
    ) -> Detection | None:
        """The result for one flow, given both models' answers. None means no alert."""
        # First choice: a known attack. The Random Forest must name an attack (not BENIGN)
        # and be sure enough.
        if label != self._benign and confidence >= threshold:
            return Detection(KNOWN_ATTACK, label, confidence, self._rules.rate(label, confidence))

        # Second choice: an anomaly. Only flows the Isolation Forest finds unusual (below 0)
        # are considered.
        if decision < 0:
            # Turn the decision value into a confidence between 0 and 1. A decision of 0 gives
            # 0.5 and lower values give higher confidence; min and max keep it inside 0 to 1.
            anomaly_confidence = min(1.0, max(0.0, 0.5 - decision))
            if anomaly_confidence >= threshold:
                severity = self._rules.rate(None, anomaly_confidence)
                return Detection(ANOMALY, None, anomaly_confidence, severity)

        # Neither model found a reason to alert.
        return None
