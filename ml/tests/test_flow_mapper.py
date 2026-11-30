import math

import pandas as pd
import pytest

from ids_ml import COLUMN_SPECS, FEATURE_COLUMNS, FeatureMappingError, FlowMapper


def raw_flow(**overrides):
    """A flow as cicflowmeter writes it: every source column plus the identifiers."""
    row = {spec.source: 1.0 for spec in COLUMN_SPECS}
    row.update(
        src_ip="10.0.0.5",
        dst_ip="10.0.0.9",
        src_port=51514,
        dst_port=22,
        protocol=6,
        timestamp="2026-12-01 10:00:00",
    )
    row.update(overrides)
    return row


def dataset_frame(rows=1):
    """A CIC-IDS2017 style frame: padded headers, the duplicate column, port and label."""
    data = {f" {name}": [2.0] * rows for name in FEATURE_COLUMNS}
    data[" Destination Port"] = [80] * rows
    data[" Fwd Header Length.1"] = [2.0] * rows
    data[" Label"] = ["BENIGN"] * rows
    return pd.DataFrame(data)


@pytest.fixture
def mapper():
    return FlowMapper()


def test_feature_list_has_no_duplicates_or_padding():
    assert len(FEATURE_COLUMNS) == 76
    assert len(set(FEATURE_COLUMNS)) == 76
    assert all(name == name.strip() for name in FEATURE_COLUMNS)
    assert "Destination Port" not in FEATURE_COLUMNS


def test_map_row_returns_features_in_model_order(mapper):
    features = mapper.map_row(raw_flow())
    assert list(features) == list(FEATURE_COLUMNS)
    assert all(isinstance(value, float) for value in features.values())


def test_map_row_ignores_identifier_columns(mapper):
    features = mapper.map_row(raw_flow())
    for name in ("src_ip", "dst_ip", "src_port", "dst_port", "protocol", "timestamp"):
        assert name not in features


def test_times_are_converted_from_seconds_to_microseconds(mapper):
    features = mapper.map_row(raw_flow(flow_duration=1.5, flow_iat_mean=0.002, idle_max=3.0))
    assert features["Flow Duration"] == pytest.approx(1_500_000)
    assert features["Flow IAT Mean"] == pytest.approx(2000)
    assert features["Idle Max"] == pytest.approx(3_000_000)


def test_non_time_columns_keep_their_value(mapper):
    features = mapper.map_row(raw_flow(flow_byts_s=5321.2, tot_fwd_pkts=14))
    assert features["Flow Bytes/s"] == pytest.approx(5321.2)
    assert features["Total Fwd Packets"] == 14


def test_renamed_columns_land_under_the_dataset_name(mapper):
    features = mapper.map_row(
        raw_flow(fwd_act_data_pkts=7, fwd_seg_size_min=20, init_fwd_win_byts=512)
    )
    assert features["act_data_pkt_fwd"] == 7
    assert features["min_seg_size_forward"] == 20
    assert features["Init_Win_bytes_forward"] == 512


def test_infinite_and_missing_values_become_zero(mapper):
    features = mapper.map_row(
        raw_flow(flow_byts_s=math.inf, flow_pkts_s=float("nan"), down_up_ratio=None)
    )
    assert features["Flow Bytes/s"] == 0.0
    assert features["Flow Packets/s"] == 0.0
    assert features["Down/Up Ratio"] == 0.0


def test_missing_column_is_reported_by_name(mapper):
    row = raw_flow()
    del row["flow_iat_std"]
    del row["idle_min"]
    with pytest.raises(FeatureMappingError) as error:
        mapper.map_row(row)
    assert error.value.missing == ["flow_iat_std", "idle_min"]


def test_non_numeric_value_is_rejected(mapper):
    with pytest.raises(ValueError):
        mapper.map_row(raw_flow(flow_duration="fast"))


def test_map_frame_keeps_the_index_and_maps_every_row(mapper):
    frame = pd.DataFrame([raw_flow(), raw_flow(flow_duration=2.0)], index=[10, 11])
    mapped = mapper.map_frame(frame)
    assert list(mapped.index) == [10, 11]
    assert list(mapped.columns) == list(FEATURE_COLUMNS)
    assert mapped["Flow Duration"].tolist() == [1_000_000, 2_000_000]


def test_align_dataset_strips_headers_and_drops_extras(mapper):
    aligned = mapper.align_dataset(dataset_frame(rows=3))
    assert list(aligned.columns) == list(FEATURE_COLUMNS)
    assert len(aligned) == 3
    assert "Label" not in aligned.columns


def test_align_dataset_cleans_inf_and_nan(mapper):
    frame = dataset_frame(rows=2)
    frame.loc[0, " Flow Bytes/s"] = math.inf
    frame.loc[1, " Flow Packets/s"] = float("nan")
    aligned = mapper.align_dataset(frame)
    assert aligned.loc[0, "Flow Bytes/s"] == 0.0
    assert aligned.loc[1, "Flow Packets/s"] == 0.0


def test_align_dataset_reports_missing_features(mapper):
    frame = dataset_frame().drop(columns=[" Active Mean"])
    with pytest.raises(FeatureMappingError) as error:
        mapper.align_dataset(frame)
    assert error.value.missing == ["Active Mean"]


def test_live_and_dataset_paths_share_columns_and_order(mapper):
    live = mapper.map_frame(pd.DataFrame([raw_flow()]))
    trained_on = mapper.align_dataset(dataset_frame())
    assert list(live.columns) == list(trained_on.columns)
