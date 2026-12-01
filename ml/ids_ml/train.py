"""Trains both models on CIC-IDS2017 and saves the baseline results.

Run it from the ml/ folder:
    python -m ids_ml.train --data-dir data/cic2017/MachineLearningCVE --out-dir models
"""

import argparse
import json
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn

from ids_ml.alert_scorer import DEFAULT_THRESHOLD, AlertScorer
from ids_ml.dataset import fingerprint, load_cic2017, stratified_split
from ids_ml.metrics import MetricsEvaluator
from ids_ml.trainer import ModelTrainer

HOLDOUT_FILE = "holdout.joblib"
METRICS_FILE = "baseline_metrics.json"


def run_baseline(
    data_dir: str | Path,
    out_dir: str | Path,
    *,
    threshold: float = DEFAULT_THRESHOLD,
    test_size: float = 0.2,
    seed: int = 42,
    trainer: ModelTrainer | None = None,
    drop_duplicates: bool = True,
    new_holdout: bool = False,
    log: Callable[[str], None] = print,
) -> dict[str, object]:
    """Loads the data, splits it, trains both models, scores the test set and saves everything.

    The test set is saved the first time and reused after that, so every model version is judged
    on the same flows (UC-ML-14). If the data has changed, this stops instead of quietly
    replacing the test set. Pass new_holdout=True to replace it on purpose.
    """
    out = Path(out_dir)
    trainer = trainer or ModelTrainer(seed=seed)
    started = time.monotonic()

    # Step 1: load and clean the data.
    log(f"Loading CSV files from {data_dir} ...")
    flows = load_cic2017(data_dir, drop_duplicates=drop_duplicates)
    log(
        f"  {flows.rows_read:,} rows read, {flows.duplicates_removed:,} duplicates and "
        f"{flows.rows_without_label:,} unlabelled rows removed, {len(flows.features):,} kept"
    )

    # Step 2: split into train and test. The test part is the exam the models never study.
    split = stratified_split(flows.features, flows.labels, test_size, seed)
    dataset_report = {
        "source_folder": Path(data_dir).name,
        "rows_read": flows.rows_read,
        "rows_without_label": flows.rows_without_label,
        "duplicates_removed": flows.duplicates_removed,
        "rows_kept": len(flows.features),
        "label_counts": flows.label_counts,
    }
    del flows  # the split has its own copies, so free the big table to save memory
    # The fingerprint is a short code for the test set. It shows if the data has changed.
    holdout_id = fingerprint(split.test_features, split.test_labels)
    log(f"  split: {len(split.train_features):,} train / {len(split.test_features):,} held back")

    # Step 3: save the test set the first time. On later runs, check it still matches.
    out.mkdir(parents=True, exist_ok=True)
    holdout_path = out / HOLDOUT_FILE
    if holdout_path.exists() and not new_holdout:
        stored = joblib.load(holdout_path)["fingerprint"]
        if stored != holdout_id:
            raise FileExistsError(
                f"{holdout_path} was made from different data. Models must be compared on the "
                "same held-back set, so it was not replaced. Pass new_holdout=True "
                "(--new-holdout) to replace it on purpose."
            )
    else:
        joblib.dump(
            {
                "features": split.test_features,
                "labels": split.test_labels,
                "fingerprint": holdout_id,
                "seed": seed,
                "test_size": test_size,
            },
            holdout_path,
            compress=3,
        )

    # Step 4: train both models on the training part only.
    log("Training the Random Forest and the Isolation Forest ...")
    models = trainer.train(split.train_features, split.train_labels)
    trainer.save(models, out)
    log(f"  trained in {time.monotonic() - started:,.0f}s in total so far")

    # Step 5: score the test set and add up the results.
    log("Scoring the held-back set ...")
    scorer = AlertScorer(models.classifier, models.detector)
    metrics = MetricsEvaluator(scorer).evaluate(split.test_features, split.test_labels, threshold)

    # Step 6: write a report with everything needed to repeat or write up this run.
    report: dict[str, object] = {
        # timezone.utc instead of datetime.UTC, which needs Python 3.11 (this machine has 3.10)
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),  # noqa: UP017
        "versions": {
            "scikit-learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
        },
        "dataset": dataset_report,
        "split": {
            "test_size": test_size,
            "seed": seed,
            "train_rows": len(split.train_features),
            "test_rows": len(split.test_features),
            "fingerprint": holdout_id,
        },
        "training": {
            "parameters": trainer.parameters(),
            "classifier_rows": models.classifier_rows,
            "detector_rows": models.detector_rows,
        },
        "metrics": metrics.to_dict(),
    }
    (out / METRICS_FILE).write_text(json.dumps(report, indent=2) + "\n")
    log(f"Done in {time.monotonic() - started:,.0f}s. Report: {out / METRICS_FILE}")
    return report


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--data-dir", required=True, help="folder with the CIC-IDS2017 CSV files")
    parser.add_argument("--out-dir", default="models", help="where models and metrics are written")
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--keep-duplicates", action="store_true")
    parser.add_argument(
        "--new-holdout", action="store_true", help="replace the saved held-back set on purpose"
    )
    args = parser.parse_args(argv)
    run_baseline(
        args.data_dir,
        args.out_dir,
        threshold=args.threshold,
        test_size=args.test_size,
        seed=args.seed,
        drop_duplicates=not args.keep_duplicates,
        new_holdout=args.new_holdout,
    )


if __name__ == "__main__":
    main()
