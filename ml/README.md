# ML (package C)

- `notebooks/`: exploration and training experiments (Jupyter).
- Training data goes in `ml/data/` (ignored by git, it's too big). Download CIC-IDS2017 there.
- Trained models (`*.joblib`) are also ignored by git.

What it must do (PRD 1.3):

1. Map CICFlowMeter output columns to the CIC-IDS2017 training columns.
2. Random Forest for known attack categories, Isolation Forest for anomalies.
3. Score each flow: confidence, severity, detection type, attack category.
4. "Retrain now": retrain on saved TP / BP / FP labels and report before/after scores.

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
