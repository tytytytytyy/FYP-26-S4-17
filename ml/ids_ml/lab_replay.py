"""Lab flow replay: sends known flows to a running backend and checks which ones raise alerts.

This stands in for the attack lab on a laptop. The flows come from the held-back part of
CIC-IDS2017 (flows the model never trained on), so the true label of every flow is known.
They go through the same door as a real sensor (POST /api/flows with a sensor key), the
backend scores them, and we read the alerts back and compare them with the true labels.

It is a flow replay, not a packet replay (tcpreplay) and not independent proof of accuracy:
the held-back flows come from the same dataset family as the training data.

Run it from the ml/ folder, with the backend running:
    python -m ids_ml.lab_replay --sensor-key <key> --token <login token>
"""

import argparse
import json
import time
import urllib.request
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from ids_ml.alert_scorer import BENIGN_LABEL

MAX_FLOWS_PER_REQUEST = (
    500  # the backend answers 413 above this (docs/formats.md section 1)
)


@dataclass(frozen=True)
class Sample:
    """Some held-back flows with their true labels. Both share the same index."""

    features: pd.DataFrame
    labels: pd.Series


class HoldoutSampler:
    """Picks a small, repeatable mix of normal and attack flows from the held-back set."""

    def __init__(self, seed: int = 42):
        self._seed = seed

    def sample(self, holdout: dict[str, Any], n_benign: int, per_attack: int) -> Sample:
        """Up to `n_benign` normal flows and up to `per_attack` flows of each attack type.

        Attack types are capped so that DoS Hulk (34,570 flows) does not drown out
        Heartbleed (2 flows). A type with fewer flows than the cap is used whole.
        """
        labels: pd.Series = holdout["labels"]
        rng = np.random.default_rng(self._seed)
        picked: list[Any] = []
        # Sorted so the same seed always walks the labels in the same order.
        for label in sorted(labels.unique()):
            rows = labels.index[labels == label].to_numpy()
            limit = n_benign if label == BENIGN_LABEL else per_attack
            take = min(limit, len(rows))
            picked.extend(rng.choice(rows, size=take, replace=False))
        picked = sorted(picked)
        return Sample(holdout["features"].loc[picked], labels.loc[picked])


class FlowPayloadBuilder:
    """Turns sampled rows into the flow JSON the sensor sends (docs/formats.md section 1)."""

    def build(self, sample: Sample) -> tuple[list[dict[str, Any]], dict[str, str]]:
        """Returns the flows to send, and a map of flow_id to the flow's true label."""
        started = datetime.now(timezone.utc).isoformat()
        flows: list[dict[str, Any]] = []
        truth: dict[str, str] = {}
        for position, (row_id, features) in enumerate(sample.features.iterrows()):
            flow_id = str(uuid.uuid4())
            total_bytes = features.get(
                "Total Length of Fwd Packets", 0.0
            ) + features.get("Total Length of Bwd Packets", 0.0)
            flows.append(
                {
                    "flow_id": flow_id,
                    # The held-back set has no addresses, so these are made up for the lab.
                    "src_ip": f"10.0.{position // 250}.{position % 250 + 1}",
                    "dst_ip": "10.0.255.10",
                    "src_port": 40000 + position % 20000,
                    "dst_port": 80,
                    "protocol": 6,
                    "start_time": started,
                    # CIC-IDS2017 durations are in microseconds, the flow format wants milliseconds.
                    "duration_ms": float(features["Flow Duration"]) / 1000,
                    "total_bytes": int(total_bytes),
                    "features": {
                        name: float(value) for name, value in features.items()
                    },
                }
            )
            truth[flow_id] = str(sample.labels.loc[row_id])
        return flows, truth


@dataclass
class ReplaySummary:
    """What happened to the flows we sent: which attacks raised an alert and which did not."""

    attacks_total: int = 0
    attacks_caught: int = 0
    benign_total: int = 0
    false_alarms: int = 0
    # attack type -> (caught, sent)
    per_category: dict[str, tuple[int, int]] = field(default_factory=dict)
    severity_counts: dict[str, int] = field(default_factory=dict)

    @property
    def catch_rate(self) -> float:
        """Share of attack flows that raised an alert (recall)."""
        return self.attacks_caught / self.attacks_total if self.attacks_total else 0.0

    @property
    def false_alarm_rate(self) -> float:
        """Share of normal flows that raised an alert (false positive rate)."""
        return self.false_alarms / self.benign_total if self.benign_total else 0.0

    @classmethod
    def from_results(
        cls, truth: dict[str, str], alerts: list[dict[str, Any]]
    ) -> "ReplaySummary":
        """Compares the true labels with the alerts. Alerts for flows we did not send are ignored."""
        alerted: dict[str, str] = {}
        for item in alerts:
            flow_id = str(item["flow"]["flow_id"])
            if flow_id in truth and flow_id not in alerted:  # count each flow once
                alerted[flow_id] = item["severity"]

        sent = Counter(label for label in truth.values() if label != BENIGN_LABEL)
        caught = Counter(truth[f] for f in alerted if truth[f] != BENIGN_LABEL)
        return cls(
            attacks_total=sum(sent.values()),
            attacks_caught=sum(caught.values()),
            benign_total=sum(1 for label in truth.values() if label == BENIGN_LABEL),
            false_alarms=sum(1 for f in alerted if truth[f] == BENIGN_LABEL),
            per_category={
                label: (caught[label], count) for label, count in sorted(sent.items())
            },
            severity_counts=dict(Counter(alerted.values())),
        )

    def render(self) -> str:
        """The result as plain text for the terminal and the report."""
        lines = [
            "Flow replay of held-back CIC-IDS2017 flows through POST /api/flows",
            (
                f"Attacks caught:  {self.attacks_caught} of {self.attacks_total}"
                f" ({self.catch_rate:.1%})"
            ),
            (
                f"False alarms:    {self.false_alarms} of {self.benign_total} normal flows"
                f" ({self.false_alarm_rate:.1%})"
            ),
            f"Alert severity:  {self.severity_counts or 'none'}",
            "",
            "Attack type                    caught / sent",
        ]
        for label, (caught, sent) in self.per_category.items():
            lines.append(f"  {label:<28} {caught:>4} / {sent:<4}")
        return "\n".join(lines)


class ReplayClient:
    """Talks to the backend like a sensor (sending flows) and like an analyst (reading alerts)."""

    def __init__(
        self, base_url: str, sensor_key: str, token: str, page_size: int = 200
    ):
        self._base = base_url.rstrip("/")
        self._sensor_key = sensor_key
        self._token = token
        self._page_size = page_size

    def _request(
        self, url: str, headers: dict[str, str], body: bytes | None = None
    ) -> Any:
        request = urllib.request.Request(url, data=body, headers=headers)
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.loads(response.read())

    def send_flows(self, flows: list[dict[str, Any]]) -> None:
        """Posts the flows in batches the backend accepts."""
        headers = {"Content-Type": "application/json", "X-Sensor-Key": self._sensor_key}
        for start in range(0, len(flows), MAX_FLOWS_PER_REQUEST):
            batch = flows[start : start + MAX_FLOWS_PER_REQUEST]
            self._request(
                f"{self._base}/api/flows",
                headers,
                json.dumps({"flows": batch}).encode(),
            )

    def fetch_alerts(self) -> list[dict[str, Any]]:
        """Every alert in the workspace, read page by page."""
        headers = {"Authorization": f"Bearer {self._token}"}
        alerts: list[dict[str, Any]] = []
        page = 1
        while True:
            url = f"{self._base}/api/alerts?page={page}&page_size={self._page_size}"
            data = self._request(url, headers)
            alerts.extend(data["items"])
            if not data["items"] or len(alerts) >= data["total"]:
                return alerts
            page += 1

    def wait_for_alerts(
        self, quiet_polls: int = 3, interval: float = 2.0, timeout: float = 300.0
    ):
        """Reads alerts until their number stops growing, because scoring runs in the background."""
        deadline = time.monotonic() + timeout
        alerts = self.fetch_alerts()
        steady = 0
        while steady < quiet_polls and time.monotonic() < deadline:
            time.sleep(interval)
            latest = self.fetch_alerts()
            steady = steady + 1 if len(latest) == len(alerts) else 0
            alerts = latest
        return alerts


def run_replay(
    client: ReplayClient,
    holdout: dict[str, Any],
    n_benign: int,
    per_attack: int,
    seed: int,
) -> ReplaySummary:
    """Samples flows, sends them, waits for the alerts and returns the summary."""
    sample = HoldoutSampler(seed).sample(holdout, n_benign, per_attack)
    flows, truth = FlowPayloadBuilder().build(sample)
    client.send_flows(flows)
    return ReplaySummary.from_results(truth, client.wait_for_alerts())


def main() -> None:
    """Command line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--holdout", default="models/holdout.joblib")
    parser.add_argument("--backend-url", default="http://127.0.0.1:8000")
    parser.add_argument("--sensor-key", required=True, help="from POST /api/sensors")
    parser.add_argument(
        "--token", required=True, help="access token of a logged-in analyst"
    )
    parser.add_argument("--benign", type=int, default=800, help="normal flows to send")
    parser.add_argument(
        "--per-attack", type=int, default=25, help="flows per attack type"
    )
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    holdout = joblib.load(Path(args.holdout))
    client = ReplayClient(args.backend_url, args.sensor_key, args.token)
    print(run_replay(client, holdout, args.benign, args.per_attack, args.seed).render())


if __name__ == "__main__":
    main()
