"""Trains the two models: Random Forest (known attacks) and Isolation Forest (odd flows)."""

from dataclasses import dataclass
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from ids_ml.alert_scorer import BENIGN_LABEL, DEFAULT_ANOMALY_EXTREME

CLASSIFIER_FILE = "classifier.joblib"
DETECTOR_FILE = "anomaly_detector.joblib"

# Of the normal flows the Isolation Forest itself flags, the score below which 99% fall counts as
# "most extreme". The scorer maps it to an anomaly confidence of 1.0.
EXTREME_PERCENTILE = 99.0


def cap_classes(
    features: pd.DataFrame,
    labels: pd.Series,
    class_caps: dict[str, int],
    default_cap: int | None,
    seed: int,
) -> tuple[pd.DataFrame, pd.Series]:
    """Keeps at most `cap` rows of each class, picked at random. Smaller classes are kept in full.

    `class_caps` sets the cap for named classes and `default_cap` is used for the rest
    (None means no cap).
    """
    # A seeded random generator, so the same seed always picks the same rows.
    rng = np.random.default_rng(seed)
    values = labels.to_numpy()
    positions = np.arange(len(values))
    kept = []
    # Go through the classes one by one (BENIGN, DoS Hulk, ...) and choose rows from each.
    for name in pd.unique(values):
        rows = positions[values == name]
        cap = class_caps.get(name, default_cap)
        # Too many rows? Keep a random selection of `cap` of them. Otherwise keep them all.
        if cap is not None and len(rows) > cap:
            rows = rng.choice(rows, size=cap, replace=False)
        kept.append(rows)
    # Put the chosen rows back in their original order.
    chosen = np.sort(np.concatenate(kept))
    return features.iloc[chosen], labels.iloc[chosen]


@dataclass(frozen=True)
class TrainedModels:
    classifier: RandomForestClassifier
    detector: IsolationForest
    classifier_rows: dict[str, int]  # how many rows of each class the Random Forest trained on
    detector_rows: int  # how many normal rows the Isolation Forest trained on


class ModelTrainer:
    """Trains both models on the training part of the split.

    Random Forest: learns each attack type. Normal traffic is capped at `benign_cap` rows and
    each attack type at `attack_cap`, so the huge classes do not use up all the memory or drown
    out the small ones. Small attack types are kept in full.

    Isolation Forest: looks only at normal flows, so it learns what normal looks like and flags
    anything very different. `contamination` is the share of normal flows it is allowed to call
    odd, so a lower value makes it flag fewer flows. The scikit-learn default ("auto") flagged
    about 8% of normal flows in our test, which is too noisy. We first used 0.01 (1% false
    alarms), then lowered it to 0.005 after the 3 Dec meeting, because the dashboard showed too
    many false alarms. On the held-back set this halved the false alarms (3,876 to 2,063) and
    the recall stayed the same, because every attack in CIC-IDS2017 is a type the Random Forest
    already knows. The lab run has to show how it copes with traffic it has not seen.

    The caps only apply to training rows. The test set keeps its real proportions.
    """

    def __init__(
        self,
        *,
        n_estimators: int = 100,
        min_samples_leaf: int = 2,
        contamination: float | str = 0.005,
        benign_cap: int = 400_000,
        attack_cap: int = 100_000,
        anomaly_sample: int = 200_000,
        benign_label: str = BENIGN_LABEL,
        seed: int = 42,
        n_jobs: int = -1,
    ):
        self.n_estimators = n_estimators
        self.min_samples_leaf = min_samples_leaf
        self.contamination = contamination
        self.benign_cap = benign_cap
        self.attack_cap = attack_cap
        self.anomaly_sample = anomaly_sample
        self.benign_label = benign_label
        self.seed = seed
        self.n_jobs = n_jobs

    def parameters(self) -> dict[str, object]:
        """The settings used, so they can be saved in the report."""
        return {
            "n_estimators": self.n_estimators,
            "min_samples_leaf": self.min_samples_leaf,
            "contamination": self.contamination,
            "benign_cap": self.benign_cap,
            "attack_cap": self.attack_cap,
            "anomaly_sample": self.anomaly_sample,
            "seed": self.seed,
        }

    def benign_sample(self, features: pd.DataFrame, labels: pd.Series) -> pd.DataFrame:
        """A random sample of normal flows only (at most `anomaly_sample`)."""
        is_benign = (labels == self.benign_label).to_numpy()
        sample, _ = cap_classes(
            features[is_benign],
            labels[is_benign],
            {self.benign_label: self.anomaly_sample},
            None,
            self.seed + 1,
        )
        return sample

    @staticmethod
    def anomaly_extreme(detector: IsolationForest, normal: pd.DataFrame) -> float:
        """How far below 0 the detector's own outliers go, at the 99th percentile."""
        strength = -detector.decision_function(normal)
        outliers = strength[strength > 0]
        if len(outliers) == 0:
            return DEFAULT_ANOMALY_EXTREME
        return float(np.percentile(outliers, EXTREME_PERCENTILE))

    def train(self, features: pd.DataFrame, labels: pd.Series) -> TrainedModels:
        # Both kinds of flow are needed: normal ones to learn what normal is, attacks to learn
        # the attack types.
        is_benign = labels == self.benign_label
        if not is_benign.any():
            raise ValueError(f"No {self.benign_label} rows to train on")
        if is_benign.all():
            raise ValueError(f"Need at least one attack class besides {self.benign_label}")

        # Trim the huge classes first, so training fits in memory and finishes quickly.
        sampled_features, sampled_labels = cap_classes(
            features,
            labels,
            {self.benign_label: self.benign_cap},
            self.attack_cap,
            self.seed,
        )
        # min_samples_leaf=2 means every leaf holds at least 2 rows, which keeps the trees smaller.
        # The seed makes a rerun give the same model.
        classifier = RandomForestClassifier(
            n_estimators=self.n_estimators,
            min_samples_leaf=self.min_samples_leaf,
            n_jobs=self.n_jobs,
            random_state=self.seed,
        ).fit(sampled_features, sampled_labels)

        # The Isolation Forest only ever sees normal flows.
        normal = self.benign_sample(features, labels)
        detector = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            n_jobs=self.n_jobs,
            random_state=self.seed,
        ).fit(normal)
        # Saved inside the detector file, so the scorer gets it with the model.
        detector.anomaly_extreme_ = self.anomaly_extreme(detector, normal)

        # Count the rows used for each class, for the report.
        rows = {str(name): int(n) for name, n in sampled_labels.value_counts().items()}
        return TrainedModels(classifier, detector, rows, len(normal))

    @staticmethod
    def save(models: TrainedModels, directory: str | Path) -> tuple[Path, Path]:
        """Saves the two models and returns their file paths."""
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        classifier_path = directory / CLASSIFIER_FILE
        detector_path = directory / DETECTOR_FILE
        joblib.dump(models.classifier, classifier_path, compress=3)
        joblib.dump(models.detector, detector_path, compress=3)
        return classifier_path, detector_path
