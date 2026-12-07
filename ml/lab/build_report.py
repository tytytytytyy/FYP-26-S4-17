"""Build the new baseline_metrics.json for the retrained model (model B).

Usage:
  python build_report.py <old models dir> <model B dir> <live.pkl> <out json> [--ml-dir ML_DIR]

<old models dir> must hold the old baseline_metrics.json and holdout.joblib.
<model B dir> holds the new classifier.joblib and anomaly_detector.joblib.
<live.pkl> is the output of label_replay.py for the replay run.

The CIC numbers come from scoring the saved held-back set with model B. The live numbers
come from the labelled replay flows. The training recipe is typed in below, so check
LIVE_TRAIN_ROWS and SAME_REPLAY_TEST_BLOCKS against the output of retrain_live.py.
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import pandas as pd
import sklearn

THRESHOLD = 0.5

# Live rows used for training model B (from retrain_live.py, after duplicate removal).
LIVE_TRAIN_ROWS = {"BENIGN": 45347, "DDoS": 21310, "PortScan": 1550, "Bot": 99}

# Model B on the live test blocks (blocks 2 and 7), copied from retrain_live.py results.
SAME_REPLAY_TEST_BLOCKS = {
    "precision": 0.9817,
    "recall": 0.9991,
    "f1": 0.9903,
    "false_positive_rate": 0.0094,
}

# How the old baseline did on the windows it was tested on (from the earlier replay runs).
BASELINE_ON_TRAINING_WINDOWS = {"PortScan": "5 of 25,965 flagged", "Bot": "7 of 123 flagged"}

CAVEATS = [
    "Same dataset family and same attacker IPs, so this is not independent proof.",
    "No unseen DDoS window.",
    "Bot has only about 237 flows.",
    "Labels come from attacker IPs and time windows, not the original CIC label files.",
]

# Columns in the labelled pickle that are not model features.
META_COLUMNS = ("pk", "win", "src", "dst", "dport", "label", "alerted")


def class_cap(label):
    """Return the training cap for a class (BENIGN is capped higher than attacks)."""
    return 400_000 if label == "BENIGN" else 100_000


def training_rows(old_rows):
    """Add the live train rows to the old per-class row counts, then apply the caps again."""
    rows = dict(old_rows)
    for label, extra in LIVE_TRAIN_ROWS.items():
        rows[label] = min(class_cap(label), rows.get(label, 0) + extra)
    return rows


def unseen_window_results(live_pkl):
    """Count flagged flows in the three replay windows that were never used for training.

    For PortScan and Bot it also counts distinct feature rows, because many flows repeat.
    """
    df = pd.read_pickle(live_pkl)
    features = [c for c in df.columns if c not in META_COLUMNS]
    unseen = {}
    for win, label in [("u-portscan", "PortScan"), ("u-bot", "Bot")]:
        group = df[(df.win == win) & (df.label == label)]
        distinct = group.groupby(features, sort=False).alerted.max()
        unseen[label] = {
            "flows": int(len(group)),
            "flagged": int(group.alerted.sum()),
            "distinct_flows": int(len(distinct)),
            "distinct_flagged": int(distinct.sum()),
        }
    benign = df[(df.win.str.startswith("u-")) & (df.label == "BENIGN")]
    unseen["BENIGN"] = {
        "flows": int(len(benign)),
        "flagged": int(benign.alerted.sum()),
        "false_positive_rate": float(benign.alerted.mean()),
    }
    return unseen


def build_report(old, metrics, unseen):
    """Put the pieces together in the same layout as the report that train.py writes."""
    extra_note = (
        "sensor-built flows from replaying the CIC-IDS2017 Friday captures, "
        "labelled by attacker IP and time window"
    )
    return {
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "versions": {
            "scikit-learn": sklearn.__version__,
            "pandas": old["versions"]["pandas"],
            "numpy": old["versions"]["numpy"],
        },
        "dataset": {**old["dataset"], "extra_training_flows": extra_note},
        "split": old["split"],
        "training": {
            "parameters": old["training"]["parameters"],
            "classifier_rows": training_rows(old["training"]["classifier_rows"]),
            "detector_rows": old["training"]["detector_rows"],
            "live_train_rows": LIVE_TRAIN_ROWS,
        },
        "metrics": metrics,
        "live_replay": {
            "unseen_windows": unseen,
            "same_replay_test_blocks": SAME_REPLAY_TEST_BLOCKS,
            "baseline_on_training_windows": BASELINE_ON_TRAINING_WINDOWS,
            "caveats": CAVEATS,
        },
    }


def main():
    """Check the holdout, score model B on it, build the report and write it as JSON."""
    parser = argparse.ArgumentParser(description="Build baseline_metrics.json for model B.")
    parser.add_argument("old_dir", help="folder with the old baseline_metrics.json and holdout")
    parser.add_argument("model_dir", help="folder with the new model files")
    parser.add_argument("live_pkl", help="labelled flows from label_replay.py")
    parser.add_argument("out_json", help="where to write the new report")
    parser.add_argument(
        "--ml-dir",
        default=str(Path(__file__).resolve().parents[1]),
        help="folder that contains the ids_ml package (default: this repo's ml folder)",
    )
    args = parser.parse_args()

    sys.path.insert(0, args.ml_dir)
    from ids_ml.alert_scorer import AlertScorer
    from ids_ml.metrics import MetricsEvaluator

    old = json.loads((Path(args.old_dir) / "baseline_metrics.json").read_text())
    holdout = joblib.load(Path(args.old_dir) / "holdout.joblib")
    print("holdout fingerprint", holdout["fingerprint"], "report", old["split"]["fingerprint"])
    # Same fingerprint means model B is scored on exactly the rows the old model was scored on.
    assert holdout["fingerprint"] == old["split"]["fingerprint"], "holdout does not match report"

    scorer = AlertScorer.load_from_folder(args.model_dir)
    evaluator = MetricsEvaluator(scorer)
    metrics = evaluator.evaluate(holdout["features"], holdout["labels"], THRESHOLD).to_dict()
    names = ("precision", "recall", "f1", "false_positive_rate")
    print({name: metrics[name] for name in names})

    unseen = unseen_window_results(args.live_pkl)
    print(json.dumps(unseen, indent=1))

    report = build_report(old, metrics, unseen)
    Path(args.out_json).write_text(json.dumps(report, indent=2) + "\n")
    print("written", args.out_json)


if __name__ == "__main__":
    main()
