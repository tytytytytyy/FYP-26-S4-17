"""Reads the active model's results from the metrics file that ml/ids_ml/train.py writes."""

import json
from pathlib import Path

from app.schemas import CategoryScore, Disposition, ModelPerformance, ModelScores

METRICS_FILE = "baseline_metrics.json"
MODEL_NAMES = ["Random Forest", "Isolation Forest"]
BASE_DATASET = "CIC-IDS2017"


class ModelNotAvailableError(Exception):
    """No metrics file exists yet, so no model has been trained."""


def read_model_performance(model_dir: str | Path) -> ModelPerformance:
    """Scores of the active model, measured on the held-back set."""
    path = Path(model_dir) / METRICS_FILE
    if not path.is_file():
        raise ModelNotAvailableError("No model has been trained yet.")
    report = json.loads(path.read_text(encoding="utf-8"))
    metrics = report["metrics"]
    return ModelPerformance(
        # The first training run has no version number in its report, so it counts as version 1.
        version=f"v{report.get('version', 1)}",
        trained_at=report["trained_at"],
        precision=metrics["precision"],
        recall=metrics["recall"],
        f1=metrics["f1"],
        false_positive_rate=metrics["false_positive_rate"],
        models=MODEL_NAMES,
        base_dataset=BASE_DATASET,
        # Analyst labels are not stored yet, so every count is 0 until they are.
        labels_by_disposition={disposition.value: 0 for disposition in Disposition},
        by_category=read_category_scores(metrics),
    )


def model_is_trained(model_dir: str | Path) -> bool:
    """True when a trained model's report exists, so there is something to retrain."""
    return (Path(model_dir) / METRICS_FILE).is_file()


def read_category_scores(metrics: dict) -> list[CategoryScore]:
    """Recall per attack category, A to Z.

    The numbers are the `per_category` scores that training saves in baseline_metrics.json.
    The list is empty when the report has none, for example one written by an older run.
    """
    per_category = metrics.get("per_category", {})
    return [
        CategoryScore(category=name, flows=scores["support"], recall=scores["recall"])
        for name, scores in sorted(per_category.items())
    ]


def read_active_scores(model_dir: str | Path) -> ModelScores | None:
    """The active model's four scores, or None when no model has been trained yet.

    Retraining compares the new model with these (ml/ids_ml/retrainer.py reads the same report),
    so the Retrain page can show each score before and after.
    """
    path = Path(model_dir) / METRICS_FILE
    if not path.is_file():
        return None
    report = json.loads(path.read_text(encoding="utf-8"))
    metrics = report.get("metrics", {})
    return ModelScores(
        version=f"v{report.get('version', 1)}",
        precision=metrics.get("precision"),
        recall=metrics.get("recall"),
        f1=metrics.get("f1"),
        false_positive_rate=metrics.get("false_positive_rate"),
    )
