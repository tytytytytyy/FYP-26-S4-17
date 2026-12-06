"""Keeps every trained model version in a folder with its status, and switches the active one."""

import json
import os
import shutil
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path

from ids_ml.train import METRICS_FILE
from ids_ml.trainer import CLASSIFIER_FILE, DETECTOR_FILE, ModelTrainer, TrainedModels

VERSIONS_FOLDER = "versions"
REGISTRY_FILE = "registry.json"
VERSION_REPORT_FILE = "report.json"
BASELINE_SOURCE = "baseline"


class VersionStatus(str, Enum):
    """The statuses the PRD gives a model version."""

    ACTIVE = "Active"
    HELD = "Held"
    REJECTED = "Rejected"
    SUPERSEDED = "Superseded"
    NO_CHANGE = "No change"
    ROLLED_BACK = "Rolled back"


def _replace_file(write, target: Path) -> None:
    """Writes `target` through a temporary file, so a reader never sees a half-written file."""
    temporary = target.parent / f".{target.name}.tmp"
    write(temporary)
    os.replace(temporary, target)


def _write_json(path: Path, data: object) -> None:
    _replace_file(lambda tmp: tmp.write_text(json.dumps(data, indent=2) + "\n"), path)


class ModelVersionStore:
    """Saves each trained model under models_dir/versions/<id>/ and tracks which one is active.

    The active model's files are also kept in models_dir itself, because that is where the
    scorer and the performance page look. Deploying a version copies its files there.
    """

    def __init__(self, models_dir: str | Path):
        self._root = Path(models_dir)
        self._folder = self._root / VERSIONS_FOLDER
        self._registry = self._folder / REGISTRY_FILE

    def versions(self) -> list[dict]:
        """Every version, oldest first. Empty until the baseline is registered."""
        if not self._registry.is_file():
            return []
        return json.loads(self._registry.read_text())["versions"]

    def active(self) -> dict | None:
        """The version that is live now, or None before the baseline is registered."""
        return next((v for v in self.versions() if v["status"] == VersionStatus.ACTIVE), None)

    def report(self, version_id: int) -> dict:
        """The saved report (metrics, training details, gate result) of one version."""
        self._entry(version_id)
        return json.loads((self._folder / str(version_id) / VERSION_REPORT_FILE).read_text())

    def ensure_baseline(self) -> dict:
        """Registers the models already in the folder as version 1, the first time only."""
        existing = self.versions()
        if existing:
            return existing[0]
        files = [self._root / name for name in (CLASSIFIER_FILE, DETECTOR_FILE, METRICS_FILE)]
        if not all(path.is_file() for path in files):
            raise FileNotFoundError(f"No baseline model found in {self._root}. Train one first.")

        report = json.loads((self._root / METRICS_FILE).read_text())
        report["version"] = 1
        folder = self._folder / "1"
        folder.mkdir(parents=True, exist_ok=True)
        for name in (CLASSIFIER_FILE, DETECTOR_FILE):
            shutil.copyfile(self._root / name, folder / name)
        _write_json(folder / VERSION_REPORT_FILE, report)
        entry = self._new_entry(1, VersionStatus.ACTIVE, BASELINE_SOURCE, report.get("trained_at"))
        self._save([entry])
        return entry

    def live_version(self) -> dict:
        """The version that is live now, registering the baseline first if nothing exists yet.

        Retraining compares against this one. The first entry in the list is always the
        baseline, which stops being live after the first deployment.
        """
        self.ensure_baseline()
        active = self.active()
        if active is None:
            raise RuntimeError("No model version is active, so there is nothing to compare with.")
        return active

    def add(self, models: TrainedModels, report: dict, status: VersionStatus, source: str) -> int:
        """Saves a trained model as a new version and returns its id.

        A version added as ACTIVE is deployed at once. Any other status only stores it.
        """
        versions = self.versions()
        version_id = max((v["id"] for v in versions), default=0) + 1
        report = {**report, "version": version_id}
        folder = self._folder / str(version_id)
        ModelTrainer.save(models, folder)
        _write_json(folder / VERSION_REPORT_FILE, report)

        stored_status = VersionStatus.NO_CHANGE if status is VersionStatus.ACTIVE else status
        versions.append(self._new_entry(version_id, stored_status, source))
        self._save(versions)
        if status is VersionStatus.ACTIVE:
            self.deploy(version_id)
        return version_id

    def deploy(self, version_id: int) -> None:
        """Makes a stored version the active one. The old active version becomes Superseded."""
        self._entry(version_id)
        folder = self._folder / str(version_id)
        for name in (CLASSIFIER_FILE, DETECTOR_FILE):
            _replace_file(
                lambda tmp, name=name: shutil.copyfile(folder / name, tmp), self._root / name
            )
        # The performance page reads this file, so it now describes the new model.
        _replace_file(
            lambda tmp: shutil.copyfile(folder / VERSION_REPORT_FILE, tmp),
            self._root / METRICS_FILE,
        )

        versions = self.versions()
        for version in versions:
            if version["id"] == version_id:
                version["status"] = VersionStatus.ACTIVE
            elif version["status"] == VersionStatus.ACTIVE:
                version["status"] = VersionStatus.SUPERSEDED
        self._save(versions)

    def _entry(self, version_id: int) -> dict:
        for version in self.versions():
            if version["id"] == version_id:
                return version
        raise KeyError(f"No model version {version_id}")

    @staticmethod
    def _new_entry(version_id: int, status: VersionStatus, source: str, created_at=None) -> dict:
        # timezone.utc instead of datetime.UTC, which needs Python 3.11
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")  # noqa: UP017
        return {
            "id": version_id,
            "status": status,
            "source": source,
            "created_at": created_at or now,
        }

    def _save(self, versions: list[dict]) -> None:
        self._folder.mkdir(parents=True, exist_ok=True)
        _write_json(self._registry, {"versions": versions})
