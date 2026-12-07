# ML (package C)

- `notebooks/`: exploration and training experiments (Jupyter).
- Training data goes in `ml/data/` (ignored by git, it's too big). Download CIC-IDS2017 there.
- Trained models (`*.joblib`) are also ignored by git.

What it must do (PRD 1.3):

1. Map CICFlowMeter output columns to the CIC-IDS2017 training columns.
2. Random Forest for known attack categories, Isolation Forest for anomalies.
3. Score each flow: confidence, severity, detection type, attack category.
4. "Retrain now": retrain on saved TP / BP / FP labels and report before/after scores.

## Install the package

The backend and the other tools import `ids_ml`. From the repo root, in your virtual environment:

```
pip install -e ml            # scorer and trainer (scikit-learn, pandas, numpy, joblib)
pip install -e "ml[dev]"     # also pytest and jupyter, for working on the ML code
pip install -e "ml[explain]" # also shap, not needed to score flows
```

The versions are fixed to the ones the models are trained with, because a model file saved with one
scikit-learn version may not load with another. The trained models are not part of the package.
They are read from `ml/models`.

## Train the baseline models

Put the CIC-IDS2017 CSV files under `ml/data/` (any sub-folder), then from `ml/`:

```
python -m ids_ml.train --data-dir data/cic2017/MachineLearningCVE --out-dir models
```

It loads and cleans the CSVs, drops exact duplicate flows, makes one stratified 80/20 split, trains
the Random Forest and the Isolation Forest on the 80%, and scores the held-back 20% through
`AlertScorer`. About a minute and 2 GB of memory.

Written to `ml/models/`:

- `classifier.joblib`, `anomaly_detector.joblib`: the two models (ignored by git).
  The detector file also carries `anomaly_extreme_`, the score that gives an anomaly confidence of 1.0.
- `holdout.joblib`: the held-back flows (ignored by git). Every model version is judged on these
  same flows (UC-ML-14). A later run on different data stops instead of replacing them; pass
  `--new-holdout` to replace them on purpose.
- `baseline_metrics.json`: precision, recall, F1, false-positive rate and recall per attack
  category, with the number of test flows behind each score. Scores for Heartbleed, SQL injection
  and Infiltration rest on only a handful of flows.

## Score flows (for the backend)

Load the scorer once when the backend starts, then score each batch of flows from `POST /api/flows`:

```python
from ids_ml import AlertScorer

scorer = AlertScorer.load_from_folder("ml/models")
results = scorer.score_flows(flows, threshold=workspace_threshold)
```

- `flows` are the flows exactly as the sensor sends them (`docs/formats.md` section 1). Only each flow's
  `features` is used, because the sensor already gave them the model's names and units.
- `results` has one entry per flow, in the same order: a `Detection` (`detection_type`, `attack_category`,
  `confidence`, `severity`) or `None` when no alert is needed. `score_flow(flow)` does the same for one flow.
- A flow that lacks a feature the model needs raises `FeatureMappingError` and names the missing columns.
- 500 flows take about 0.03 seconds. Run it as a background task, so the sensor still gets its `202` quickly.
- The MITRE details, the alert row, the saving and the WebSocket message are added by the backend.
  `explanation` (SHAP) is not built yet and stays null.

## Lab flow replay (demo without a live attack lab)

`ids_ml/lab_replay.py` sends known flows to a running backend and checks which ones raise alerts.
It picks flows from the held-back set (`models/holdout.joblib`), posts them to `POST /api/flows` with a
sensor key, waits for the background scoring, reads the alerts from `GET /api/alerts` and compares them
with the true labels.

1. Start the backend and log in as an owner. Create a sensor (`POST /api/sensors`) and keep its key.
2. From the `ml/` folder run:

```bash
python -m ids_ml.lab_replay --sensor-key <key> --token <login token>
```

It prints how many attacks raised an alert, how many normal flows raised a false alarm, the alert
severities and the result for each attack type. Options: `--benign` (default 800 normal flows),
`--per-attack` (default 25 flows per attack type; rarer types are sent whole), `--seed`,
`--backend-url`, `--holdout`.

This is a flow replay, not a packet replay (tcpreplay) and not independent proof of accuracy: the flows
come from the same dataset family as the training data, and the sample caps big attack types, so the
catch rate is not the same number as the recall in `baseline_metrics.json`.
