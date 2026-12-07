"""Turns saved flows into alerts and tells the open dashboards (package D).

POST /api/flows saves the flows and answers 202 straight away. `score_new_flows` then runs as a
background task: it scores the flows with Khalis's AlertScorer, saves an Alert for each detection
and pushes `alert.created` over the WebSocket.
"""

import logging
import sys
from pathlib import Path
from typing import Any

from fastapi.concurrency import run_in_threadpool
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import models
from app.config import settings
from app.db import SessionLocal
from app.hub import hub
from app.mitre import mitre_for
from app.schemas import Alert, AlertStatus, Flow, UserRef

log = logging.getLogger(__name__)

# Tests replace this to use an in-memory database.
session_factory = SessionLocal

_scorer: Any = None
_UNSET = object()
_loaded_version: Any = _UNSET  # which model files _scorer was loaded from


def _model_version(models_dir: Path) -> tuple | None:
    """A fingerprint of the two model files, or None while they are missing.

    Khalis's retraining replaces these files, so a changed fingerprint means a new model.
    """
    try:
        files = (models_dir / "classifier.joblib", models_dir / "anomaly_detector.joblib")
        return tuple((f.stat().st_mtime_ns, f.stat().st_size) for f in files)
    except OSError:
        return None


def _load_scorer(models_dir: Path) -> Any:
    ml_code = str(Path(settings.ml_code_dir).resolve())
    if ml_code not in sys.path:
        sys.path.insert(0, ml_code)
    from ids_ml.alert_scorer import AlertScorer

    return AlertScorer.load(models_dir / "classifier.joblib", models_dir / "anomaly_detector.joblib")


def get_scorer() -> Any | None:
    """The AlertScorer, or None when the models have not been trained yet.

    The model files are checked on every call (two cheap file lookups). If they changed, for
    example after a retrain, the new model is loaded, so the backend never needs a restart.
    A missing or broken model must not break flow ingest: flows are still saved, they just raise
    no alerts until `python -m ids_ml.train` has written working models (see the README).
    """
    global _scorer, _loaded_version
    models_dir = Path(settings.ml_models_dir)
    version = _model_version(models_dir)
    if version == _loaded_version:
        return _scorer  # same files as last time (or still missing / still broken)
    _loaded_version = version
    if version is None:
        _scorer = None
        log.warning("No trained models in %s, no alerts will be raised", models_dir)
        return None
    try:
        _scorer = _load_scorer(models_dir)
        log.info("Alert scorer loaded from %s", models_dir)
    except Exception as err:  # missing packages, bad model files
        _scorer = None
        log.warning("Alert scorer not available, no alerts will be raised: %s", err)
    return _scorer


def to_alert_out(alert: models.Alert) -> Alert:
    """The agreed Alert shape (formats.md section 3) from a database row."""
    mitre = mitre_for(alert.attack_category) if alert.attack_category else None
    return Alert(
        id=alert.id,
        created_at=alert.created_at,
        severity=alert.severity,
        confidence=alert.confidence,
        detection_type=alert.detection_type,
        attack_category=alert.attack_category,
        mitre=mitre,
        explanation=alert.explanation or None,
        status=alert.status,
        assigned_to=UserRef(id=alert.assigned_to.id, name=alert.assigned_to.name)
        if alert.assigned_to
        else None,
        disposition=alert.disposition,
        disposition_reason=alert.disposition_reason,
        closed_at=alert.closed_at,
        sensors=list(alert.sensor_names or []),
        flow=Flow(**alert.flow.data),
    )


async def push(workspace_id: int, kind: str, alert: models.Alert) -> None:
    """Sends one alert message to every open dashboard of the workspace."""
    message = {"type": kind, "data": to_alert_out(alert).model_dump(mode="json")}
    await hub.broadcast(workspace_id, message)


def create_alerts(db: Session, flow_pks: list[int]) -> list[models.Alert]:
    """Scores the flows and saves one Alert per detection. Returns the new alerts."""
    scorer = get_scorer()
    if scorer is None or not flow_pks:
        return []
    import pandas as pd  # only needed once there is a model to score with

    flows = list(db.scalars(select(models.FlowRecord).where(models.FlowRecord.id.in_(flow_pks))))
    already = set(
        db.scalars(select(models.Alert.flow_pk).where(models.Alert.flow_pk.in_(flow_pks)))
    )
    flows = [f for f in flows if f.id not in already]
    if not flows:
        return []

    sensors = {
        s.id: s.name
        for s in db.scalars(
            select(models.Sensor).where(models.Sensor.id.in_({f.sensor_id for f in flows}))
        )
    }
    workspaces = {
        w.id: w
        for w in db.scalars(
            select(models.Workspace).where(models.Workspace.id.in_({f.workspace_id for f in flows}))
        )
    }

    created: list[models.Alert] = []
    # The threshold is per workspace (UC-SU-44), so each workspace is scored on its own.
    for workspace_id, workspace in workspaces.items():
        mine = [f for f in flows if f.workspace_id == workspace_id]
        features = pd.DataFrame([f.data.get("features", {}) for f in mine])
        try:
            detections = scorer.score_features(features, workspace.min_confidence)
        except Exception as err:  # e.g. a flow without the model's feature columns
            log.warning("Could not score %d flows for workspace %s: %s", len(mine), workspace_id, err)
            continue
        for flow, detection in zip(mine, detections):
            if detection is None:
                continue
            mitre = mitre_for(detection.attack_category)
            alert = models.Alert(
                workspace_id=workspace_id,
                flow_pk=flow.id,
                severity=detection.severity,
                confidence=detection.confidence,
                detection_type=detection.detection_type,
                attack_category=detection.attack_category,
                mitre_tactic=mitre.tactic if mitre else None,
                mitre_technique=mitre.technique if mitre else None,
                status=AlertStatus.new.value,
                sensor_names=[sensors.get(flow.sensor_id, "Unknown sensor")],
            )
            db.add(alert)
            db.flush()
            db.add(models.AlertEvent(alert_id=alert.id, action="Alert created"))
            created.append(alert)
    db.commit()
    for alert in created:
        db.refresh(alert)
    return created


def _score_and_load(flow_pks: list[int]) -> list[tuple[int, Alert]]:
    """Runs in a worker thread: scoring and saving block, so they stay off the event loop."""
    with session_factory() as db:
        alerts = create_alerts(db, flow_pks)
        return [(a.workspace_id, to_alert_out(a)) for a in alerts]


async def score_new_flows(flow_pks: list[int]) -> None:
    """Background task started by POST /api/flows."""
    try:
        results = await run_in_threadpool(_score_and_load, flow_pks)
        for workspace_id, alert in results:
            await hub.broadcast(
                workspace_id, {"type": "alert.created", "data": alert.model_dump(mode="json")}
            )
    except Exception:
        # The sensor already got its 202, so the only thing left to do is leave a trace.
        log.exception("Scoring %d new flows failed", len(flow_pks))
