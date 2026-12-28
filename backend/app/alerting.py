"""Turns saved flows into alerts and tells the open dashboards (package D).

POST /api/flows saves the flows and answers 202 straight away. `score_new_flows` then runs as a
background task: it checks the flows against the workspace's custom rules, scores the rest with
Khalis's AlertScorer, saves an Alert for each detection and pushes `alert.created` over the WebSocket.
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
from app.rules import rule_matches
from app.schemas import Alert, AlertStatus, DetectionType, Flow, UserRef

log = logging.getLogger(__name__)

# What the Activity log says when an analyst escalates. "Escalated by" is read back from it.
ESCALATED_ACTION = "Escalated to a Senior Analyst"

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


def escalated_by(alert: models.Alert) -> str | None:
    """Who escalated the alert, read from the Activity log. "System" when a suspension did it."""
    if alert.status != AlertStatus.escalated.value:
        return None
    for event in reversed(alert.events):
        if event.action.startswith("Escalated"):
            return event.user.name if event.user else "System"
    return None


def to_alert_out(alert: models.Alert) -> Alert:
    """The agreed Alert shape (formats.md section 3) from a database row."""
    mitre = mitre_for(alert.attack_category) if alert.attack_category else None
    # "On Hold" was removed. A row that was not migrated yet (python -m app.init_db) shows as In Progress.
    status = AlertStatus.in_progress.value if alert.status == "On Hold" else alert.status
    return Alert(
        id=alert.id,
        created_at=alert.created_at,
        severity=alert.severity,
        confidence=alert.confidence,
        detection_type=alert.detection_type,
        attack_category=alert.attack_category,
        mitre=mitre,
        explanation=alert.explanation or None,
        status=status,
        assigned_to=UserRef(id=alert.assigned_to.id, name=alert.assigned_to.name)
        if alert.assigned_to
        else None,
        assigned_role=alert.assigned_to.role if alert.assigned_to else None,
        escalated_by=escalated_by(alert),
        disposition=alert.disposition,
        disposition_reason=alert.disposition_reason,
        closed_at=alert.closed_at,
        sensors=list(alert.sensor_names or []),
        rule_name=alert.rule_link.rule_name if alert.rule_link else None,
        flow=Flow(**alert.flow.data),
    )


async def push(workspace_id: int, kind: str, alert: models.Alert) -> None:
    """Sends one alert message to every open dashboard of the workspace."""
    message = {"type": kind, "data": to_alert_out(alert).model_dump(mode="json")}
    await hub.broadcast(workspace_id, message)


def rule_alert(
    db: Session, flow: models.FlowRecord, rule: models.DetectionRule, sensor: str
) -> models.Alert:
    """An alert for a flow that matched a custom rule (UC-SU-40). The rule sets severity and category."""
    mitre = mitre_for(rule.attack_category)
    alert = models.Alert(
        workspace_id=flow.workspace_id,
        flow_pk=flow.id,
        severity=rule.severity,
        confidence=1.0,  # the flow met every condition, so there is no doubt to report
        detection_type=DetectionType.custom_rule.value,
        attack_category=rule.attack_category,
        mitre_tactic=mitre.tactic if mitre else None,
        mitre_technique=mitre.technique if mitre else None,
        status=AlertStatus.new.value,
        sensor_names=[sensor],
    )
    db.add(alert)
    db.flush()
    db.add(models.RuleAlert(alert_id=alert.id, rule_id=rule.id, rule_name=rule.name))
    db.add(models.AlertEvent(alert_id=alert.id, action="Alert created", note=f"Rule: {rule.name}"))
    return alert


def model_alert(db: Session, flow: models.FlowRecord, detection: Any, sensor: str) -> models.Alert:
    mitre = mitre_for(detection.attack_category)
    alert = models.Alert(
        workspace_id=flow.workspace_id,
        flow_pk=flow.id,
        severity=detection.severity,
        confidence=detection.confidence,
        detection_type=detection.detection_type,
        attack_category=detection.attack_category,
        mitre_tactic=mitre.tactic if mitre else None,
        mitre_technique=mitre.technique if mitre else None,
        status=AlertStatus.new.value,
        sensor_names=[sensor],
    )
    db.add(alert)
    db.flush()
    db.add(models.AlertEvent(alert_id=alert.id, action="Alert created"))
    return alert


def score_flows(scorer: Any, pd: Any, flows: list[models.FlowRecord], threshold: float, workspace_id: int):
    """One result per flow. One bad flow must not stop the others from being scored.

    The whole batch is tried first because that is fastest. If it fails (for example one flow has no
    features), the flows are scored one by one, and only the bad ones are skipped.
    """
    try:
        frame = pd.DataFrame([f.data.get("features", {}) for f in flows])
        return scorer.score_features(frame, threshold)
    except Exception as err:  # e.g. a flow without the model's feature columns
        log.warning("Batch of %d flows for workspace %s failed (%s), scoring one by one", len(flows), workspace_id, err)
    results = []
    for flow in flows:
        try:
            frame = pd.DataFrame([flow.data.get("features", {})])
            results.append(scorer.score_features(frame, threshold)[0])
        except Exception as err:
            log.warning("Skipping flow %s in workspace %s: %s", flow.flow_id, workspace_id, err)
            results.append(None)
    return results


def create_alerts(db: Session, flow_pks: list[int]) -> list[models.Alert]:
    """Checks the flows against custom rules, scores the rest and saves one Alert per detection.

    A flow that matches an active rule gets the rule's alert, because the owner set that rule on
    purpose. The other flows go to the model. Rules still work while the model files are missing.
    """
    if not flow_pks:
        return []
    scorer = get_scorer()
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

    def sensor_name(flow: models.FlowRecord) -> str:
        return sensors.get(flow.sensor_id, "Unknown sensor")

    created: list[models.Alert] = []
    # Rules and the threshold (UC-SU-44) are per workspace, so each workspace is handled on its own.
    for workspace_id, workspace in workspaces.items():
        mine = [f for f in flows if f.workspace_id == workspace_id]
        rules = list(
            db.scalars(
                select(models.DetectionRule)
                .where(
                    models.DetectionRule.workspace_id == workspace_id,
                    models.DetectionRule.is_active.is_(True),
                )
                .order_by(models.DetectionRule.id)
            )
        )
        to_score = []
        for flow in mine:
            # The oldest matching rule wins, so the same flow always gets the same rule.
            rule = next((r for r in rules if rule_matches(r, flow.data)), None)
            if rule is not None:
                created.append(rule_alert(db, flow, rule, sensor_name(flow)))
            else:
                to_score.append(flow)

        if scorer is None or not to_score:
            continue
        detections = score_flows(scorer, pd, to_score, workspace.min_confidence, workspace_id)
        for flow, detection in zip(to_score, detections):
            if detection is not None:
                created.append(model_alert(db, flow, detection, sensor_name(flow)))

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
