"""Model endpoints (Khalis): scores of the active model, and retraining it (UC-SU-45, UC-ML-14)."""

from collections import Counter
from collections.abc import Callable, Sequence
from datetime import date

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app import audit

from app.config import settings
from app.db import get_db
from app.models import AuditEntry, User
from app.model_info import (
    ModelNotAvailableError,
    model_is_trained,
    read_active_scores,
    read_model_performance,
)
from app.retraining import (
    AnalystFlow,
    LabelSource,
    RetrainRunner,
    RunInProgressError,
    get_label_source,
    get_retrain_job,
    get_runner,
)
from app.schemas import (
    Disposition,
    ModelPerformance,
    RetrainPreview,
    RetrainRequest,
    RetrainRunStatus,
    Role,
)
from app.security import get_current_user, require_role

router = APIRouter(prefix="/api/model", tags=["model"])

IN_PROGRESS = "A model retraining run is already in progress"
NO_LABELS = "No new labels available for the selected scope"


@router.get("/performance", dependencies=[Depends(get_current_user)])
def model_performance() -> ModelPerformance:
    """Scores of the active model (UC-SU-45). Any logged-in user can view them."""
    try:
        return read_model_performance(settings.ml_models_dir)
    except ModelNotAvailableError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@router.post("/retrain", status_code=status.HTTP_202_ACCEPTED)
def start_retraining(
    background: BackgroundTasks,
    request: RetrainRequest = Body(default_factory=RetrainRequest),
    user: User = Depends(require_role(Role.ml_engineer)),
    db: Session = Depends(get_db),
    runner: RetrainRunner = Depends(get_runner),
    labels: LabelSource = Depends(get_label_source),
    job: Callable[[str, str, Sequence[AnalystFlow]], object] = Depends(get_retrain_job),
) -> RetrainRunStatus:
    """Starts retraining in the background and returns a run id to check on (UC-ML-14).

    Training takes minutes, so the answer comes straight away and the result is read from
    GET /api/model/retrain/{run_id}.
    """
    # The checks follow the order of the use case: run in progress, then labels.
    if runner.is_running():
        raise HTTPException(status.HTTP_409_CONFLICT, IN_PROGRESS)
    if not model_is_trained(settings.ml_models_dir):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No model has been trained yet.")
    flows = list(labels.accepted_flows(request.date_from, request.date_to))
    if not flows:
        raise HTTPException(status.HTTP_409_CONFLICT, NO_LABELS)
    try:
        run = runner.begin(before=read_active_scores(settings.ml_models_dir))
    except RunInProgressError:
        raise HTTPException(status.HTTP_409_CONFLICT, IN_PROGRESS) from None

    # UC-ML-14 step 10: the start and the gate outcome both go in the audit log.
    audit.record(
        db, user, "Model retraining started", "Model", f"Run {run.run_id[:8]}: {len(flows)} labels"
    )
    db.commit()

    models_dir, data_dir = settings.ml_models_dir, settings.ml_data_dir
    bind, user_id = db.get_bind(), user.id

    def run_and_record() -> None:
        runner.execute(run.run_id, lambda: job(models_dir, data_dir, flows))
        record_outcome(bind, user_id, runner.status(run.run_id))

    background.add_task(run_and_record)
    return run


def record_outcome(bind, user_id: int, run: RetrainRunStatus) -> None:
    """Writes how a run ended to the audit log. The request's session is closed by now."""
    if run.outcome is not None:
        detail = f"Run {run.run_id[:8]}: {run.outcome.version} {run.outcome.status}"
    else:
        detail = f"Run {run.run_id[:8]}: failed"
    with Session(bind) as db:
        db.add(
            AuditEntry(
                user_id=user_id, action="Model retraining finished", target="Model", detail=detail
            )
        )
        db.commit()


@router.get("/retrain/preview", dependencies=[Depends(require_role(Role.ml_engineer))])
def retraining_preview(
    date_from: date | None = None,
    date_to: date | None = None,
    runner: RetrainRunner = Depends(get_runner),
    labels: LabelSource = Depends(get_label_source),
) -> RetrainPreview:
    """How many labels a run with this scope would use, before it is confirmed (UC-ML-14 step 6).

    The count is the same list POST /api/model/retrain trains on, so a workspace that withdrew
    its consent (4a) is already left out.
    """
    try:
        scope = RetrainRequest(date_from=date_from, date_to=date_to)
    except ValueError as error:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "date_from must not be after date_to"
        ) from error
    flows = labels.accepted_flows(scope.date_from, scope.date_to)
    counts = Counter(flow.disposition for flow in flows)
    return RetrainPreview(
        labels=len(flows),
        labels_by_disposition={d.value: counts.get(d.value, 0) for d in Disposition},
        running=runner.is_running(),
    )


# Declared before /retrain/{run_id}, so "latest" is not read as a run id.
@router.get("/retrain/latest", dependencies=[Depends(require_role(Role.ml_engineer))])
def latest_retraining(runner: RetrainRunner = Depends(get_runner)) -> RetrainRunStatus | None:
    """The most recent run since the server started, or null if there has been none."""
    return runner.latest()


@router.get("/retrain/{run_id}", dependencies=[Depends(require_role(Role.ml_engineer))])
def retraining_status(run_id: str, runner: RetrainRunner = Depends(get_runner)) -> RetrainRunStatus:
    """How a retraining run is going, and its outcome when it has finished."""
    try:
        return runner.status(run_id)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such retraining run") from None
