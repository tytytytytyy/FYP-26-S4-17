# Lab scripts (one-off analysis)

These three scripts are what we used to check the model on traffic built by our own sensor,
and to retrain it (risk R3, train/serve skew). They are **one-off analysis scripts**. They are
not part of the `ids_ml` package and they have no tests. They are here so the numbers in the
Tech Doc (section 4.4 and risk R3) can be checked and repeated.

## Why

The first model was trained on the flow files that come with CIC-IDS2017. The sensor builds
its flows with cicflowmeter, and the features come out a bit different, so the first model
flagged almost nothing on sensor flows. We replayed the CIC-IDS2017 Friday capture through
the sensor, labelled the flows, and retrained with those flows added.

## Order

1. **Replay.** In the lab VM, `tcpreplay` sends time slices of `Friday-WorkingHours.pcap`
   (cut with `editcap`) onto a dummy network interface. The sensor builds flows and the
   backend stores them and its alerts in a SQLite database. Write down the UTC start and
   end of every slice.
2. **Label.** `label_replay.py` gives each flow a label from its time window and the known
   attacker IPs.
3. **Retrain.** `retrain_live.py` trains model A (live only) and model B (CIC train rows
   plus live train rows) and compares them with the old model.
4. **Build the report.** `build_report.py` scores model B on the saved held-back CIC test
   set and writes the new `baseline_metrics.json`.

Run them from the repo root (use the `ml` virtual environment so `ids_ml` can be imported):

```
python ml/lab/label_replay.py sensor.db live.pkl
python ml/lab/retrain_live.py live.pkl ml/data/cic2017/MachineLearningCVE old-models out
python ml/lab/build_report.py old-models out/B live.pkl new_baseline_metrics.json
```

`old-models` is a folder with the old `classifier.joblib`, `anomaly_detector.joblib`,
`baseline_metrics.json` and `holdout.joblib`. Each script has `--help`.

## Inputs

- The sensor database from the replay (`flows` and `alerts` tables).
- The CIC-IDS2017 CSV files in `ml/data/cic2017/MachineLearningCVE` (not in git).
- The old models and `ml/models/holdout.joblib` (not in git). `build_report.py` checks that the
  holdout fingerprint matches the old report, so model B is scored on the same rows.

## Things to change if you replay again

- `DAY` and `WINDOWS` in `label_replay.py` are the dates and times of our run. A flow's
  `start_time` comes from the sensor clock, so these must match your own `replay-times.log`.
- `LIVE_TRAIN_ROWS` and `SAME_REPLAY_TEST_BLOCKS` in `build_report.py` are typed in. Copy them
  from the `retrain_live.py` output.
- `build_report.py` reads a labelled pickle that has windows named `u-portscan`, `u-bot` and
  `u-benign` (the unseen windows). `retrain_live.py` leaves every `u-` window out of training,
  so they stay a fair check.

## Checked

Re-running the three scripts on the lab database gave the same labelled flows, the same
model B predictions and the same `baseline_metrics.json` as the files in `ml/models`
(apart from the `trained_at` time).

## Caveats (also in the Tech Doc)

- Same dataset family and same attacker IPs, so this is not independent proof.
- No unseen DDoS window.
- Bot has only about 237 flows.
- Labels come from attacker IPs and time windows, not the original CIC label files.
- The live flows are split by blocks of arrival order. Many flows repeat, so exact duplicates
  are removed first and the test blocks are kept apart from the train blocks.
