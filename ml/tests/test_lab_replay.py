"""Tests for the lab flow replay: sampling the held-back set, building flows and summing up results."""

import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pandas as pd
import pytest

from ids_ml import FEATURE_COLUMNS
from ids_ml.lab_replay import (
    FlowPayloadBuilder,
    HoldoutSampler,
    ReplayClient,
    ReplaySummary,
)


@pytest.fixture
def holdout():
    """A small fake held-back set: 300 normal flows and three attack types of different sizes."""
    labels = (
        ["BENIGN"] * 300 + ["DoS Hulk"] * 60 + ["PortScan"] * 10 + ["Heartbleed"] * 2
    )
    features = pd.DataFrame(
        {name: range(len(labels)) for name in FEATURE_COLUMNS}, dtype="float64"
    )
    return {"features": features, "labels": pd.Series(labels, name="Label")}


# ---------- HoldoutSampler ----------


def test_sampler_takes_the_asked_number_of_normal_flows(holdout):
    sample = HoldoutSampler(seed=1).sample(holdout, n_benign=50, per_attack=5)
    assert (sample.labels == "BENIGN").sum() == 50


def test_sampler_caps_each_attack_type_and_keeps_small_ones_whole(holdout):
    sample = HoldoutSampler(seed=1).sample(holdout, n_benign=50, per_attack=5)
    counts = sample.labels.value_counts()
    assert counts["DoS Hulk"] == 5  # capped
    assert counts["PortScan"] == 5  # capped
    assert counts["Heartbleed"] == 2  # only 2 exist, so all of them are used


def test_sampler_gives_the_same_rows_for_the_same_seed(holdout):
    first = HoldoutSampler(seed=7).sample(holdout, n_benign=40, per_attack=4)
    second = HoldoutSampler(seed=7).sample(holdout, n_benign=40, per_attack=4)
    assert list(first.features.index) == list(second.features.index)


def test_sampler_changes_rows_for_a_different_seed(holdout):
    first = HoldoutSampler(seed=1).sample(holdout, n_benign=40, per_attack=4)
    second = HoldoutSampler(seed=2).sample(holdout, n_benign=40, per_attack=4)
    assert list(first.features.index) != list(second.features.index)


def test_sampler_keeps_features_and_labels_aligned(holdout):
    sample = HoldoutSampler(seed=1).sample(holdout, n_benign=20, per_attack=3)
    assert list(sample.features.index) == list(sample.labels.index)
    # Each fake row is labelled by its position, so the label must match the original row.
    for row, label in sample.labels.items():
        assert holdout["labels"].loc[row] == label


def test_sampler_does_not_fail_when_there_are_fewer_normal_flows_than_asked(holdout):
    sample = HoldoutSampler(seed=1).sample(holdout, n_benign=10_000, per_attack=3)
    assert (sample.labels == "BENIGN").sum() == 300


# ---------- FlowPayloadBuilder ----------


@pytest.fixture
def sample(holdout):
    return HoldoutSampler(seed=1).sample(holdout, n_benign=6, per_attack=2)


def test_builder_makes_one_flow_per_row_with_the_format_fields(sample):
    flows, _ = FlowPayloadBuilder().build(sample)
    assert len(flows) == len(sample.labels)
    expected = {
        "flow_id", "src_ip", "dst_ip", "src_port", "dst_port",
        "protocol", "start_time", "duration_ms", "total_bytes", "features",
    }  # fmt: skip
    assert set(flows[0]) == expected


def test_builder_uses_unique_uuid_flow_ids(sample):
    flows, _ = FlowPayloadBuilder().build(sample)
    ids = [flow["flow_id"] for flow in flows]
    assert len(set(ids)) == len(ids)
    for flow_id in ids:
        uuid.UUID(flow_id)  # raises if it is not a UUID


def test_builder_returns_the_true_label_for_each_flow_id(sample):
    flows, truth = FlowPayloadBuilder().build(sample)
    assert set(truth) == {flow["flow_id"] for flow in flows}
    assert sorted(truth.values()) == sorted(sample.labels)


def test_builder_sends_every_model_feature_as_a_plain_float(sample):
    flows, _ = FlowPayloadBuilder().build(sample)
    features = flows[0]["features"]
    assert list(features) == list(FEATURE_COLUMNS)
    assert all(isinstance(value, float) for value in features.values())
    json.dumps(flows)  # must be valid JSON (no numpy types, no NaN)


def test_builder_converts_duration_from_microseconds_to_milliseconds(sample):
    flows, _ = FlowPayloadBuilder().build(sample)
    row = sample.features.iloc[0]
    assert flows[0]["duration_ms"] == pytest.approx(row["Flow Duration"] / 1000)


# ---------- ReplaySummary ----------


def alert(flow_id, category, severity="High"):
    """The parts of an alert from GET /api/alerts that the summary reads."""
    return {
        "attack_category": category,
        "severity": severity,
        "flow": {"flow_id": flow_id},
    }


@pytest.fixture
def truth():
    return {
        "a1": "DoS Hulk", "a2": "DoS Hulk", "a3": "PortScan", "a4": "PortScan",
        "b1": "BENIGN", "b2": "BENIGN", "b3": "BENIGN", "b4": "BENIGN",
    }  # fmt: skip


def test_summary_counts_attacks_caught_and_missed(truth):
    alerts = [alert("a1", "DoS Hulk"), alert("a3", "PortScan"), alert("a4", None)]
    summary = ReplaySummary.from_results(truth, alerts)
    assert summary.attacks_total == 4
    assert summary.attacks_caught == 3
    assert summary.catch_rate == pytest.approx(0.75)


def test_summary_counts_false_alarms_on_normal_flows(truth):
    alerts = [alert("b1", "Bot"), alert("a1", "DoS Hulk")]
    summary = ReplaySummary.from_results(truth, alerts)
    assert summary.benign_total == 4
    assert summary.false_alarms == 1
    assert summary.false_alarm_rate == pytest.approx(0.25)


def test_summary_reports_catch_rate_per_attack_type(truth):
    alerts = [alert("a1", None), alert("a2", None), alert("a3", None)]
    summary = ReplaySummary.from_results(truth, alerts)
    assert summary.per_category["DoS Hulk"] == (2, 2)
    assert summary.per_category["PortScan"] == (1, 2)


def test_summary_counts_alerts_by_severity(truth):
    alerts = [
        alert("a1", None, "High"),
        alert("a2", None, "Low"),
        alert("a3", None, "High"),
    ]
    summary = ReplaySummary.from_results(truth, alerts)
    assert summary.severity_counts == {"High": 2, "Low": 1}


def test_summary_counts_a_flow_once_even_if_two_alerts_point_at_it(truth):
    alerts = [alert("a1", None), alert("a1", None)]
    summary = ReplaySummary.from_results(truth, alerts)
    assert summary.attacks_caught == 1


def test_summary_ignores_alerts_for_flows_it_did_not_send(truth):
    alerts = [alert("someone-else", "Bot"), alert("a1", None)]
    summary = ReplaySummary.from_results(truth, alerts)
    assert summary.attacks_caught == 1
    assert summary.false_alarms == 0


def test_summary_has_zero_rates_when_nothing_was_sent():
    summary = ReplaySummary.from_results({}, [])
    assert summary.catch_rate == 0.0
    assert summary.false_alarm_rate == 0.0


def test_summary_text_names_what_the_replay_is(truth):
    text = ReplaySummary.from_results(truth, [alert("a1", None)]).render()
    assert "flow replay" in text.lower()
    assert "DoS Hulk" in text


# ---------- ReplayClient (talks to a real local HTTP server, no mocks) ----------


class FakeBackend(BaseHTTPRequestHandler):
    """Records every POST /api/flows and answers like the real backend."""

    received: ClassVar[list] = []
    alerts_pages: ClassVar[list] = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeBackend.received.append((self.headers.get("X-Sensor-Key"), body["flows"]))
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        reply = {"received": len(body["flows"]), "duplicates": 0}
        self.wfile.write(json.dumps(reply).encode())

    def do_GET(self):
        page = int(self.path.split("page=")[1].split("&")[0])
        pages = FakeBackend.alerts_pages
        items = pages[page - 1] if page <= len(pages) else []
        total = sum(len(p) for p in pages)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"items": items, "total": total}).encode())

    def log_message(self, *args):  # keep the test output quiet
        pass


@pytest.fixture
def backend_url():
    FakeBackend.received = []
    FakeBackend.alerts_pages = []
    server = HTTPServer(("127.0.0.1", 0), FakeBackend)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def test_client_sends_flows_in_batches_of_at_most_500_with_the_sensor_key(backend_url):
    flows = [{"flow_id": str(i)} for i in range(1_200)]
    client = ReplayClient(backend_url, sensor_key="sk_test", token="jwt")
    client.send_flows(flows)
    sizes = [len(batch) for _, batch in FakeBackend.received]
    assert sizes == [500, 500, 200]
    assert {key for key, _ in FakeBackend.received} == {"sk_test"}


def test_client_reads_alerts_from_every_page(backend_url):
    FakeBackend.alerts_pages = [[{"id": 1}, {"id": 2}], [{"id": 3}]]
    client = ReplayClient(backend_url, sensor_key="sk_test", token="jwt", page_size=2)
    assert [a["id"] for a in client.fetch_alerts()] == [1, 2, 3]
