import json

import joblib
import pytest

from ids_ml.trainer import CLASSIFIER_FILE, DETECTOR_FILE, TrainedModels
from ids_ml.versions import ModelVersionStore, VersionStatus

REPORT_FILE = "baseline_metrics.json"


def fake_models(name):
    """Stand-ins for the two models. The store only saves and copies the files."""
    return TrainedModels(
        classifier=f"{name} classifier",
        detector=f"{name} detector",
        classifier_rows={},
        detector_rows=0,
    )


@pytest.fixture
def models_dir(tmp_path):
    """A folder holding a baseline model, as run_baseline leaves it."""
    folder = tmp_path / "models"
    folder.mkdir()
    joblib.dump("baseline classifier", folder / CLASSIFIER_FILE)
    joblib.dump("baseline detector", folder / DETECTOR_FILE)
    report = {"trained_at": "2026-12-01T10:00:00+00:00", "metrics": {"precision": 0.9}}
    (folder / REPORT_FILE).write_text(json.dumps(report))
    return folder


@pytest.fixture
def store(models_dir):
    return ModelVersionStore(models_dir)


def active_classifier(models_dir):
    return joblib.load(models_dir / CLASSIFIER_FILE)


def test_ensure_baseline_fails_when_there_is_no_baseline(tmp_path):
    with pytest.raises(FileNotFoundError, match="baseline"):
        ModelVersionStore(tmp_path).ensure_baseline()


def test_ensure_baseline_registers_the_current_models_as_version_1(store):
    entry = store.ensure_baseline()

    assert entry["id"] == 1
    assert entry["status"] == VersionStatus.ACTIVE
    assert entry["source"] == "baseline"
    assert store.active()["id"] == 1
    assert store.report(1)["metrics"] == {"precision": 0.9}
    assert store.report(1)["version"] == 1


def test_ensure_baseline_twice_changes_nothing(store):
    store.ensure_baseline()

    store.ensure_baseline()

    assert [v["id"] for v in store.versions()] == [1]


def test_there_is_no_active_version_before_the_baseline_is_registered(store):
    assert store.active() is None
    assert store.versions() == []


def test_the_live_version_is_the_baseline_until_something_is_deployed(store):
    assert store.live_version()["id"] == 1
    assert [v["id"] for v in store.versions()] == [1]


def test_the_live_version_follows_a_deployment(store):
    store.ensure_baseline()
    report = {"trained_at": "2026-12-05T10:00:00+00:00", "metrics": {"precision": 0.95}}
    version = store.add(fake_models("new"), report, VersionStatus.ACTIVE, "manual")

    assert store.live_version()["id"] == version


def test_a_held_version_does_not_become_the_live_one(store):
    store.ensure_baseline()
    report = {"trained_at": "2026-12-05T10:00:00+00:00", "metrics": {"precision": 0.5}}
    store.add(fake_models("held"), report, VersionStatus.HELD, "manual")

    assert store.live_version()["id"] == 1


def test_a_held_version_is_saved_but_the_active_model_stays(store, models_dir):
    store.ensure_baseline()

    version = store.add(fake_models("new"), {"metrics": {}}, VersionStatus.HELD, "manual")

    assert version == 2
    assert store.active()["id"] == 1
    assert [v["status"] for v in store.versions()] == [VersionStatus.ACTIVE, VersionStatus.HELD]
    assert active_classifier(models_dir) == "baseline classifier"
    assert json.loads((models_dir / REPORT_FILE).read_text())["metrics"] == {"precision": 0.9}


def test_a_held_version_keeps_its_own_files_for_later_review(store, models_dir):
    store.ensure_baseline()

    version = store.add(fake_models("new"), {"metrics": {}}, VersionStatus.HELD, "manual")

    saved = models_dir / "versions" / str(version)
    assert joblib.load(saved / CLASSIFIER_FILE) == "new classifier"
    assert store.report(version)["version"] == version


def test_adding_an_active_version_deploys_it(store, models_dir):
    store.ensure_baseline()
    report = {"trained_at": "2026-12-05T10:00:00+00:00", "metrics": {"precision": 0.95}}

    version = store.add(fake_models("new"), report, VersionStatus.ACTIVE, "manual")

    assert store.active()["id"] == version
    assert [v["status"] for v in store.versions()] == [
        VersionStatus.SUPERSEDED,
        VersionStatus.ACTIVE,
    ]
    assert active_classifier(models_dir) == "new classifier"
    assert joblib.load(models_dir / DETECTOR_FILE) == "new detector"
    # The performance page reads this file, so it must now describe the new model.
    shown = json.loads((models_dir / REPORT_FILE).read_text())
    assert shown["version"] == version
    assert shown["metrics"] == {"precision": 0.95}


def test_deploying_leaves_no_temporary_files_behind(store, models_dir):
    store.ensure_baseline()
    store.add(fake_models("new"), {"metrics": {}}, VersionStatus.ACTIVE, "manual")

    names = sorted(path.name for path in models_dir.iterdir())

    assert names == sorted([CLASSIFIER_FILE, DETECTOR_FILE, REPORT_FILE, "versions"])


def test_a_held_version_can_be_deployed_later(store, models_dir):
    store.ensure_baseline()
    held = store.add(fake_models("new"), {"metrics": {}}, VersionStatus.HELD, "manual")

    store.deploy(held)

    assert store.active()["id"] == held
    assert active_classifier(models_dir) == "new classifier"
    assert store.versions()[0]["status"] == VersionStatus.SUPERSEDED


def test_ids_keep_counting_up(store):
    store.ensure_baseline()

    first = store.add(fake_models("a"), {}, VersionStatus.NO_CHANGE, "manual")
    second = store.add(fake_models("b"), {}, VersionStatus.HELD, "scheduled")

    assert (first, second) == (2, 3)
    assert [v["source"] for v in store.versions()] == ["baseline", "manual", "scheduled"]


def test_asking_for_a_version_that_does_not_exist_fails(store):
    store.ensure_baseline()

    with pytest.raises(KeyError):
        store.report(9)
    with pytest.raises(KeyError):
        store.deploy(9)


def test_the_registry_survives_a_new_store_object(store, models_dir):
    store.ensure_baseline()
    store.add(fake_models("new"), {"metrics": {}}, VersionStatus.HELD, "manual")

    again = ModelVersionStore(models_dir)

    assert [v["id"] for v in again.versions()] == [1, 2]
