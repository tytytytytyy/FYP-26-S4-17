"""Runs model retraining in the background and keeps track of each run (UC-ML-14)."""

import logging
import threading
import uuid
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Protocol

from fastapi import Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models
from app.db import get_db
from app.schemas import (
    DetectionType,
    Disposition,
    MetricChange,
    ModelScores,
    RetrainOutcome,
    RetrainRunStatus,
)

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

    The real source reads the database. Tests give a fixed list instead.
    """

    def accepted_flows(
        self, date_from: date | None, date_to: date | None
    ) -> Sequence[AnalystFlow]: ...


class DatabaseLabelSource:
    """Reads the labels analysts gave when they closed alerts, from the alerts table.

    There is no review page yet (UC-ML-13 is a stretch goal), so every closed alert counts as
    accepted. Only workspaces that opted in to model improvement share their labels, and
    alerts raised by custom detection rules are left out.
    """

    def __init__(self, db: Session):
        self._db = db

    def accepted_flows(self, date_from: date | None, date_to: date | None) -> Sequence[AnalystFlow]:
        """Closed alerts with a disposition, optionally limited by the day they were closed.

        Both dates are included, so an alert closed during `date_to` still counts. Flows
        without model features are skipped, because there is nothing to learn from.
        """
        query = (
            select(models.Alert, models.FlowRecord.data)
            .join(models.FlowRecord, models.Alert.flow_pk == models.FlowRecord.id)
            .join(models.Workspace, models.Alert.workspace_id == models.Workspace.id)
            .where(models.Workspace.model_improvement_opt_in.is_(True))
            .where(models.Alert.disposition.in_([d.value for d in Disposition]))
            # A custom rule raised these, not the model, and their category is free text typed
            # by the owner, so training on them could teach the model a made-up class.
            .where(models.Alert.detection_type != DetectionType.custom_rule.value)
            .order_by(models.Alert.closed_at)
        )
        if date_from is not None:
            query = query.where(models.Alert.closed_at >= datetime.combine(date_from, time(), UTC))
        if date_to is not None:
            next_day = date_to + timedelta(days=1)
            query = query.where(models.Alert.closed_at < datetime.combine(next_day, time(), UTC))

        flows = []
        for alert, data in self._db.execute(query):
            features = (data or {}).get("features")
            if features:
                flows.append(AnalystFlow(features, alert.disposition, alert.attack_category))
        return flows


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

    def begin(self, before: ModelScores | None = None) -> RetrainRunStatus:
        """Registers a new run, or raises RunInProgressError if one is running.

        `before` is the active model's scores, so the result can be shown against them.
        """
        with self._lock:
            # Checked again here, under the lock, in case two requests arrived together.
            if self._running is not None:
                raise RunInProgressError
            run = RetrainRunStatus(
                run_id=uuid.uuid4().hex,
                status="running",
                started_at=datetime.now(UTC),
                before=before,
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

    def latest(self) -> RetrainRunStatus | None:
        """The most recent run, so the page can show it again after a reload."""
        with self._lock:
            return next(reversed(self._runs.values()), None)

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


def get_label_source(db: Session = Depends(get_db)) -> LabelSource:
    return DatabaseLabelSource(db)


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
