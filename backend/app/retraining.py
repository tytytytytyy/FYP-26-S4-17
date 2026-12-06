"""Runs model retraining in the background and keeps track of each run (UC-ML-14)."""

import logging
import threading
import uuid
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Protocol

from app.schemas import MetricChange, RetrainOutcome, RetrainRunStatus

logger = logging.getLogger(__name__)

# Finished runs are kept in memory only, so the oldest are dropped to keep it small.
MAX_RUNS_KEPT = 20


@dataclass(frozen=True)
class AnalystFlow:
    """A flow an analyst has judged: its model features, the decision and the alert's category."""

    features: dict[str, float]
    disposition: str
    attack_category: str | None


class LabelSource(Protocol):
    """Where the accepted analyst labels come from.

    The alert and label tables belong to package D. This interface lets the retraining work
    without them: the real source reads accepted labels of opted-in workspaces from the
    database, and tests give a fixed list.
    """

    def accepted_flows(
        self, date_from: date | None, date_to: date | None
    ) -> Sequence[AnalystFlow]: ...


class NoLabelSource:
    """Used until the alert tables exist: there are no labels, so nothing can be retrained."""

    def accepted_flows(self, date_from: date | None, date_to: date | None) -> Sequence[AnalystFlow]:
        return []


class RunInProgressError(Exception):
    """A retraining run is already running (UC-ML-14 5a)."""


RetrainJob = Callable[[], RetrainOutcome]


class RetrainRunner:
    """Allows one retraining run at a time and remembers how each run went.

    It lives in memory in one server process, which is enough for the demo. A restart forgets
    old runs, and several server processes would not see each other's runs.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: OrderedDict[str, RetrainRunStatus] = OrderedDict()
        self._running: str | None = None

    def is_running(self) -> bool:
        with self._lock:
            return self._running is not None

    def begin(self) -> RetrainRunStatus:
        """Registers a new run, or raises RunInProgressError if one is running."""
        with self._lock:
            # Checked again here, under the lock, in case two requests arrived together.
            if self._running is not None:
                raise RunInProgressError
            run = RetrainRunStatus(
                run_id=uuid.uuid4().hex, status="running", started_at=datetime.now(UTC)
            )
            self._runs[run.run_id] = run
            self._running = run.run_id
            while len(self._runs) > MAX_RUNS_KEPT:
                self._runs.popitem(last=False)
            return run

    def execute(self, run_id: str, job: RetrainJob) -> None:
        """Runs the job and records how it ended. Meant to run as a background task."""
        try:
            outcome = job()
            self._finish(run_id, outcome=outcome)
        except Exception:
            # The details go to the log. The user only gets a short message, because the
            # error text can contain server paths.
            logger.exception("Model retraining run %s failed", run_id)
            self._finish(run_id, error="Training failed. Check the server log and try again.")

    def status(self, run_id: str) -> RetrainRunStatus:
        """The run's current state. Raises KeyError for an unknown id."""
        with self._lock:
            return self._runs[run_id]

    def _finish(
        self, run_id: str, outcome: RetrainOutcome | None = None, error: str | None = None
    ) -> None:
        with self._lock:
            run = self._runs.get(run_id)
            if run is not None:
                self._runs[run_id] = run.model_copy(
                    update={
                        "status": "failed" if error else "finished",
                        "finished_at": datetime.now(UTC),
                        "outcome": outcome,
                        "error": error,
                    }
                )
            self._running = None


# One runner for the whole server.
runner = RetrainRunner()


def get_runner() -> RetrainRunner:
    return runner


def get_label_source() -> LabelSource:
    return NoLabelSource()


def run_retraining(models_dir: str, data_dir: str, flows: Sequence[AnalystFlow]) -> RetrainOutcome:
    """Retrains with ids_ml and turns its result into the API format.

    ids_ml is imported here, so the rest of the backend does not need the ML libraries.
    """
    from ids_ml.retrain_job import analyst_labels_from_flows, retrain_from_folder

    analyst = analyst_labels_from_flows(
        [flow.features for flow in flows],
        [flow.disposition for flow in flows],
        [flow.attack_category for flow in flows],
    )
    result = retrain_from_folder(data_dir, models_dir, analyst)
    return outcome_from_result(result)


def outcome_from_result(result) -> RetrainOutcome:
    """Turns a RetrainResult from ids_ml into the API format.

    `status` is the gate result the PRD names (Auto-approved, Held or No change), not the
    version status that ids_ml stores (Active, Held or No change).
    """
    gate = result.gate.to_dict()
    return RetrainOutcome(
        version=f"v{result.version_id}",
        status=gate["outcome"],
        improved=[MetricChange(**change) for change in gate["improved"]],
        worsened=[MetricChange(**change) for change in gate["worsened"]],
        precision=result.metrics.precision,
        recall=result.metrics.recall,
        f1=result.metrics.f1,
        false_positive_rate=result.metrics.false_positive_rate,
        analyst_labels=result.analyst_labels,
    )


def get_retrain_job() -> Callable[[str, str, Sequence[AnalystFlow]], RetrainOutcome]:
    return run_retraining
