"""Retrain on sensor-built flows and compare three models on live and CIC test flows.

Models:
  BASE  the model that was in ml/models before (read from <base dir>)
  A     trained on the live flows only
  B     trained on the CIC-IDS2017 train rows plus the live train rows (this one was shipped)

The live flows are split by contiguous blocks of arrival order, not at random, so
near-identical neighbouring flows cannot end up on both the train and the test side.

Usage:
  python retrain_live.py <live.pkl> <data dir> <base models dir> <out dir> [--ml-dir ML_DIR]

<live.pkl> is the output of label_replay.py. <data dir> holds the CIC-IDS2017 CSV files.
Results go to <out dir>/results.json and the trained models to <out dir>/A and <out dir>/B.
"""

import argparse
import gc
import json
import sys
import time
from pathlib import Path

import pandas as pd

BLOCKS = 10  # each (window, label) group is cut into this many blocks in arrival order
TEST_BLOCKS = {2, 7}  # blocks 2 and 7 are held back for testing
THRESHOLD = 0.5  # alert threshold, the same one the backend uses
SEED = 42
CIC_CAPS = ({"BENIGN": 400_000}, 100_000)  # per-class caps, same as the baseline training

START = time.monotonic()


def log(message):
    """Print a message with the elapsed seconds so a background run can be followed."""
    print(f"[{time.monotonic() - START:6.0f}s] {message}", flush=True)


def load_live_flows(live_pkl, feature_columns):
    """Load the labelled live flows, drop the ones that must not be used and remove duplicates.

    Dropped: flows after the last window, and the unseen windows (names start with "u-").
    The unseen windows are kept out of training so they stay a fair check for build_report.py.
    Duplicates are rows with the same feature values and the same label.
    """
    live = pd.read_pickle(live_pkl)
    keep = (live.win != "after") & ~live.win.str.startswith("u-")
    live = live[keep].sort_values("pk").reset_index(drop=True)
    before = len(live)
    live = live.drop_duplicates(subset=feature_columns + ["label"]).reset_index(drop=True)
    log(f"live flows {before:,}, after exact-duplicate removal {len(live):,}")
    return live


def split_live_blocks(live):
    """Split the live flows into train and test by contiguous blocks of arrival order."""
    live["group"] = live.win + "/" + live.label
    position = live.groupby("group").cumcount()  # 0, 1, 2 ... inside each group
    size = live.groupby("group").pk.transform("size")
    live["block"] = position * BLOCKS // size
    is_test = live.block.isin(TEST_BLOCKS)
    return live[~is_test], live[is_test]


def pick_numbers(metrics):
    """Keep only the headline numbers from a metrics dictionary."""
    names = ("precision", "recall", "f1", "false_positive_rate")
    return {name: metrics[name] for name in names if name in metrics}


def evaluate(name, scorer, live_test, cic_split, columns):
    """Score one model on the live test blocks and on the held-back CIC test set."""
    from ids_ml.metrics import MetricsEvaluator

    evaluator = MetricsEvaluator(scorer)
    on_live = evaluator.evaluate(live_test[columns], live_test.label, THRESHOLD).to_dict()
    on_cic = evaluator.evaluate(cic_split.test_features, cic_split.test_labels, THRESHOLD).to_dict()
    result = {
        "live": pick_numbers(on_live),
        "cic": pick_numbers(on_cic),
        "live_by_category": on_live.get("per_category"),
        "cic_by_category": on_cic.get("per_category"),
    }
    log(f"{name}: live {result['live']} | cic {result['cic']}")
    return result


def train_model_b(trainer, cic_split, live_train, columns):
    """Train model B: CIC train rows (capped as before) joined with the live train rows."""
    from ids_ml.trainer import cap_classes

    # Cap the CIC rows the same way the trainer would, before joining, to keep memory low.
    cic_features, cic_labels = cap_classes(
        cic_split.train_features, cic_split.train_labels, CIC_CAPS[0], CIC_CAPS[1], SEED
    )
    features = pd.concat([cic_features, live_train[columns].astype("float32")], ignore_index=True)
    labels = pd.concat([cic_labels, live_train.label], ignore_index=True)
    del cic_features, cic_labels
    gc.collect()
    return trainer.train(features, labels)


def main():
    """Run the whole comparison and write results.json."""
    parser = argparse.ArgumentParser(description="Retrain on live flows and compare models.")
    parser.add_argument("live_pkl", help="labelled flows from label_replay.py")
    parser.add_argument("data_dir", help="folder with the CIC-IDS2017 CSV files")
    parser.add_argument("base_dir", help="folder with the baseline classifier and detector")
    parser.add_argument("out_dir", help="folder for results.json and the trained models")
    parser.add_argument(
        "--ml-dir",
        default=str(Path(__file__).resolve().parents[1]),
        help="folder that contains the ids_ml package (default: this repo's ml folder)",
    )
    args = parser.parse_args()

    sys.path.insert(0, args.ml_dir)
    from ids_ml.alert_scorer import AlertScorer
    from ids_ml.dataset import load_cic2017, stratified_split
    from ids_ml.trainer import ModelTrainer

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)

    log("loading CIC-IDS2017 ...")
    cic = load_cic2017(args.data_dir)
    cic_split = stratified_split(cic.features, cic.labels, 0.2, SEED)
    columns = list(cic_split.train_features.columns)
    del cic
    gc.collect()

    live = load_live_flows(args.live_pkl, columns)
    live_train, live_test = split_live_blocks(live)
    log(
        "live train/test per label: "
        + json.dumps(
            {
                "train": live_train.label.value_counts().to_dict(),
                "test": live_test.label.value_counts().to_dict(),
            }
        )
    )

    results = {}
    base = AlertScorer.load_from_folder(args.base_dir)
    results["BASE"] = evaluate("BASE", base, live_test, cic_split, columns)

    trainer = ModelTrainer(seed=SEED)
    log("training A (live only) ...")
    model_a = trainer.train(live_train[columns], live_train.label)
    ModelTrainer.save(model_a, out / "A")
    scorer_a = AlertScorer(model_a.classifier, model_a.detector)
    results["A"] = evaluate("A", scorer_a, live_test, cic_split, columns)
    del model_a, scorer_a
    gc.collect()

    log("training B (CIC train + live train) ...")
    model_b = train_model_b(trainer, cic_split, live_train, columns)
    ModelTrainer.save(model_b, out / "B")
    scorer_b = AlertScorer(model_b.classifier, model_b.detector)
    results["B"] = evaluate("B", scorer_b, live_test, cic_split, columns)

    (out / "results.json").write_text(json.dumps(results, indent=2, default=str))
    log("done")


if __name__ == "__main__":
    main()
