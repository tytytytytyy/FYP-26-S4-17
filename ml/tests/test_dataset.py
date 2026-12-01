import numpy as np
import pandas as pd
import pytest

from ids_ml import FEATURE_COLUMNS
from ids_ml.dataset import load_cic2017, row_hashes, stratified_split, tidy_label


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("Web Attack � Brute Force", "Web Attack - Brute Force"),  # as the file is stored
        ("Web Attack ï¿½ XSS", "Web Attack - XSS"),  # the same bytes read as latin-1
        ("Web Attack \x96 Sql Injection", "Web Attack - Sql Injection"),  # a Windows en dash
        ("Web Attack - XSS", "Web Attack - XSS"),  # already clean
        (" DoS Hulk ", "DoS Hulk"),  # padding is stripped
        ("BENIGN", "BENIGN"),
        ("Brand New Attack", "Brand New Attack"),  # unknown labels pass through untouched
    ],
)
def test_tidy_label(raw, expected):
    assert tidy_label(raw) == expected


def test_load_gives_float32_features_and_tidy_labels(tmp_path, write_cic_csv):
    write_cic_csv(tmp_path / "monday.csv", {"BENIGN": 30, "DoS Hulk": 10})
    write_cic_csv(
        tmp_path / "thursday.csv",
        {"BENIGN": 20, "Web Attack � XSS": 8},
        seed=1,
    )

    flows = load_cic2017(tmp_path)

    assert tuple(flows.features.columns) == FEATURE_COLUMNS
    assert (flows.features.dtypes == np.float32).all()
    assert len(flows.features) == len(flows.labels) == 68
    assert list(flows.features.index) == list(range(68))
    assert flows.label_counts == {
        "BENIGN": 50,
        "DoS Hulk": 10,
        "Web Attack - XSS": 8,
    }


def test_load_finds_files_in_subfolders_in_a_fixed_order(tmp_path, write_cic_csv):
    folder = tmp_path / "MachineLearningCVE"
    folder.mkdir()
    write_cic_csv(folder / "b.csv", {"BENIGN": 5}, seed=1)
    write_cic_csv(tmp_path / "a.csv", {"BENIGN": 5}, seed=2)

    first = load_cic2017(tmp_path)
    second = load_cic2017(tmp_path)

    assert first.rows_read == 10
    pd.testing.assert_frame_equal(first.features, second.features)


def test_load_reads_a_latin1_file(tmp_path, write_cic_csv):
    write_cic_csv(
        tmp_path / "web.csv",
        {"BENIGN": 5, "Web Attack \x96 Brute Force": 5},
        encoding="latin-1",
    )

    flows = load_cic2017(tmp_path)

    assert flows.label_counts == {"BENIGN": 5, "Web Attack - Brute Force": 5}


def test_load_turns_infinite_and_missing_values_into_zero(tmp_path, make_frame):
    frame = make_frame({"BENIGN": 5})
    frame.loc[0, " Flow Bytes/s"] = np.inf
    frame.loc[1, " Flow Packets/s"] = np.nan
    frame.to_csv(tmp_path / "x.csv", index=False)

    flows = load_cic2017(tmp_path)

    assert np.isfinite(flows.features.to_numpy()).all()
    assert flows.features.loc[0, "Flow Bytes/s"] == 0
    assert flows.features.loc[1, "Flow Packets/s"] == 0


def test_load_removes_exact_duplicates_and_counts_them(tmp_path, make_frame):
    frame = make_frame({"BENIGN": 10, "DoS Hulk": 5})
    # 3 repeats inside one file, and 5 rows that also appear in a second file
    pd.concat([frame, frame.iloc[:3]]).to_csv(tmp_path / "a.csv", index=False)
    frame.iloc[10:].to_csv(tmp_path / "b.csv", index=False)

    flows = load_cic2017(tmp_path)

    assert flows.rows_read == 15 + 3 + 5
    assert flows.duplicates_removed == 8
    assert len(flows.features) == 15


def test_same_features_with_a_different_label_are_not_duplicates(tmp_path, make_frame):
    frame = make_frame({"BENIGN": 4})
    other = frame.copy()
    other[" Label"] = "DoS Hulk"
    pd.concat([frame, other]).to_csv(tmp_path / "a.csv", index=False)

    flows = load_cic2017(tmp_path)

    assert flows.duplicates_removed == 0
    assert len(flows.features) == 8


def test_duplicates_can_be_kept(tmp_path, make_frame):
    frame = make_frame({"BENIGN": 4})
    pd.concat([frame, frame]).to_csv(tmp_path / "a.csv", index=False)

    flows = load_cic2017(tmp_path, drop_duplicates=False)

    assert flows.duplicates_removed == 0
    assert len(flows.features) == 8


def test_rows_without_a_label_are_dropped_and_counted(tmp_path, make_frame):
    frame = make_frame({"BENIGN": 5})
    frame.loc[2, " Label"] = np.nan
    frame.to_csv(tmp_path / "a.csv", index=False)

    flows = load_cic2017(tmp_path)

    assert flows.rows_without_label == 1
    assert len(flows.features) == 4


def test_load_without_csv_files_explains_where_it_looked(tmp_path):
    with pytest.raises(FileNotFoundError, match=str(tmp_path)):
        load_cic2017(tmp_path)


def test_load_without_a_label_column_fails(tmp_path, make_frame):
    make_frame({"BENIGN": 3}).drop(columns=[" Label"]).to_csv(tmp_path / "a.csv", index=False)

    with pytest.raises(ValueError, match="Label"):
        load_cic2017(tmp_path)


def test_row_hash_depends_on_features_and_label(make_frame):
    frame = make_frame({"BENIGN": 3})
    features = frame[[f" {name}" for name in FEATURE_COLUMNS]]
    features.columns = FEATURE_COLUMNS
    labels = frame[" Label"]

    same = row_hashes(features, labels)
    changed_label = row_hashes(features, labels.replace("BENIGN", "Bot"))

    assert same.tolist() == row_hashes(features, labels).tolist()
    assert not set(same.tolist()) & set(changed_label.tolist())


def make_split_input(make_frame, counts):
    frame = make_frame(counts)
    labels = frame.pop(" Label").rename("Label")
    features = frame[[f" {name}" for name in FEATURE_COLUMNS]]
    features.columns = FEATURE_COLUMNS
    return features.astype(np.float32), labels


def test_split_keeps_every_class_on_both_sides(make_frame):
    counts = {"BENIGN": 100, "DoS Hulk": 40, "Heartbleed": 10}
    features, labels = make_split_input(make_frame, counts)

    split = stratified_split(features, labels, test_size=0.2, seed=7)

    assert split.test_labels.value_counts().to_dict() == {
        "BENIGN": 20,
        "DoS Hulk": 8,
        "Heartbleed": 2,
    }
    assert set(split.train_labels) == set(split.test_labels) == set(labels)
    assert len(split.train_features) + len(split.test_features) == len(features)


def test_split_sides_do_not_overlap(make_frame):
    features, labels = make_split_input(make_frame, {"BENIGN": 60, "Bot": 20})

    split = stratified_split(features, labels, test_size=0.25, seed=1)

    train = set(row_hashes(split.train_features, split.train_labels).tolist())
    test = set(row_hashes(split.test_features, split.test_labels).tolist())
    assert not train & test
    assert len(train) + len(test) == len(features)


def test_split_is_repeatable_for_the_same_seed_and_differs_for_another(make_frame):
    features, labels = make_split_input(make_frame, {"BENIGN": 60, "Bot": 20})

    a = stratified_split(features, labels, test_size=0.2, seed=3)
    b = stratified_split(features, labels, test_size=0.2, seed=3)
    c = stratified_split(features, labels, test_size=0.2, seed=4)

    assert a.test_features.index.tolist() == b.test_features.index.tolist()
    assert a.test_features.index.tolist() != c.test_features.index.tolist()


def test_split_rejects_a_class_with_a_single_row(make_frame):
    features, labels = make_split_input(make_frame, {"BENIGN": 20, "Heartbleed": 1})

    with pytest.raises(ValueError, match="Heartbleed"):
        stratified_split(features, labels, test_size=0.2, seed=1)


@pytest.mark.parametrize("size", [0, 1, -0.1, 1.5])
def test_split_rejects_a_bad_test_size(make_frame, size):
    features, labels = make_split_input(make_frame, {"BENIGN": 20, "Bot": 10})

    with pytest.raises(ValueError, match="test_size"):
        stratified_split(features, labels, test_size=size, seed=1)


def test_reading_in_small_chunks_gives_the_same_result(tmp_path, make_frame):
    frame = make_frame({"BENIGN": 30, "DoS Hulk": 12})
    pd.concat([frame, frame.iloc[:5]]).to_csv(tmp_path / "a.csv", index=False)

    whole = load_cic2017(tmp_path)
    chunked = load_cic2017(tmp_path, chunk_rows=7)

    pd.testing.assert_frame_equal(whole.features, chunked.features)
    assert whole.labels.tolist() == chunked.labels.tolist()
    assert chunked.rows_read == 47
    assert chunked.duplicates_removed == 5
