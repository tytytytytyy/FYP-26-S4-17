"""Model endpoints (Khalis): scores of the active model now, retrain and versions later."""

from fastapi import APIRouter, HTTPException

from app.config import settings
from app.model_info import ModelNotAvailableError, read_model_performance
from app.schemas import ModelPerformance

router = APIRouter(prefix="/api/model", tags=["model"])


@router.get("/performance")
def model_performance() -> ModelPerformance:
    """Scores of the active model (UC-SU-45). The login check is added when auth is merged."""
    try:
        return read_model_performance(settings.ml_models_dir)
    except ModelNotAvailableError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error
