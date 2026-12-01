import uuid

import pytest

from fake_flows import make_fake_flow
from flow_builder import FeatureMappingError, build_flow


def test_flow_has_every_field_the_backend_expects():
    flow = build_flow(make_fake_flow())
    assert set(flow) == {
        "flow_id",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "start_time",
        "duration_ms",
        "total_bytes",
        "features",
    }
    uuid.UUID(flow["flow_id"])  # fails if it is not a real UUID
    assert flow["start_time"].endswith("Z")
    assert len(flow["features"]) == 76


def test_units_are_converted():
    raw = make_fake_flow()
    raw.update(flow_duration=1.5, totlen_fwd_pkts=1000, totlen_bwd_pkts=234)
    flow = build_flow(raw)
    assert flow["duration_ms"] == pytest.approx(1500)
    assert flow["total_bytes"] == 1234
    assert flow["features"]["Flow Duration"] == pytest.approx(1_500_000)  # microseconds


def test_every_flow_gets_its_own_id():
    raw = make_fake_flow()
    assert build_flow(raw)["flow_id"] != build_flow(raw)["flow_id"]


def test_missing_column_is_reported():
    raw = make_fake_flow()
    del raw["flow_iat_mean"]
    with pytest.raises(FeatureMappingError):
        build_flow(raw)
