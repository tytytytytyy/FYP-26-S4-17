"""Model endpoints (Khalis): scores of the active model, and retraining it (UC-SU-45, UC-ML-14)."""

from collections.abc import Callable, Sequence

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, status

from app.config import settings
from app.model_info import ModelNotAvailableError, model_is_trained, read_model_performance
from app.retraining import (
    AnalystFlow,
    LabelSource,
    RetrainRunner,
    RunInProgressError,
    get_label_source,
    get_retrain_job,
    get_runner,
)
from app.schemas import ModelPerformance, RetrainRequest, RetrainRunStatus, Role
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


@router.post(
    "/retrain",
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_role(Role.ml_engineer))],
)
def start_retraining(
    background: BackgroundTasks,
    request: RetrainRequest = Body(default_factory=RetrainRequest),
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
        run = runner.begin()
    except RunInProgressError:
        raise HTTPException(status.HTTP_409_CONFLICT, IN_PROGRESS) from None

    models_dir, data_dir = settings.ml_models_dir, settings.ml_data_dir
    background.add_task(runner.execute, run.run_id, lambda: job(models_dir, data_dir, flows))
    return run


@router.get("/retrain/{run_id}", dependencies=[Depends(require_role(Role.ml_engineer))])
def retraining_status(run_id: str, runner: RetrainRunner = Depends(get_runner)) -> RetrainRunStatus:
    """How a retraining run is going, and its outcome when it has finished."""
    try:
        return runner.status(run_id)
    except KeyError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such retraining run") from None
