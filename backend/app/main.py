import asyncio

from fastapi import Depends, FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.hub import hub
from app.models import User
from app.routers.admin import router as admin_router
from app.routers.audit_log import router as audit_log_router
from app.routers.alerts import router as alerts_router
from app.routers.auth import router as auth_router
from app.routers.dashboard import router as dashboard_router
from app.routers.feedback import router as feedback_router
from app.routers.ingest import router as ingest_router
from app.routers.me import router as me_router
from app.routers.mfa import router as mfa_router
from app.routers.model import router as model_router
from app.routers.model_improvement import router as model_improvement_router
from app.routers.performance import router as performance_router
from app.routers.rules import router as rules_router
from app.routers.sensors import router as sensors_router
from app.routers.team import router as team_router
from app.routers.thresholds import router as thresholds_router
from app.security import user_from_token

WS_UNAUTHORIZED = 4401
RECHECK_SECONDS = 30  # how often an open live feed checks the session is still valid

app = FastAPI(title="HITL IDS API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins.split(","),
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(me_router)
app.include_router(mfa_router)
app.include_router(admin_router)
app.include_router(audit_log_router)
app.include_router(model_router)
app.include_router(performance_router)
app.include_router(ingest_router)
app.include_router(sensors_router)
app.include_router(team_router)
app.include_router(rules_router)
app.include_router(thresholds_router)
app.include_router(model_improvement_router)
# Before alerts_router, so /api/alerts/export.csv is not read as /api/alerts/{alert_id}.
app.include_router(dashboard_router)
app.include_router(alerts_router)
app.include_router(feedback_router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


def session_still_valid(db: Session, user_id: int, token_version: int) -> bool:
    """False once the user has logged out, been suspended or changed their password."""
    user = db.get(User, user_id)
    valid = user is not None and user.token_version == token_version and not user.is_suspended
    db.close()  # give the connection back between checks
    return valid


@app.websocket("/ws/alerts")
async def alerts_socket(ws: WebSocket, token: str | None = None, db: Session = Depends(get_db)) -> None:
    """Live alerts. Connect with ws://localhost:8000/ws/alerts?token=<JWT> (formats.md section 4).

    The session is checked again every RECHECK_SECONDS, so the feed stops soon after the user
    logs out, is suspended or changes password. The token's 30-minute expiry is not checked
    again here, because the page renews its token while the user is active (NFR-S3).
    """
    user = user_from_token(db, token)
    if user is None:
        db.close()
        # Browsers cannot read a 401 on a socket, so close with an app-level code the page can check.
        await ws.close(code=WS_UNAUTHORIZED)
        return
    user_id, token_version, workspace_id = user.id, user.token_version, user.workspace_id
    db.close()  # a dashboard stays connected for hours, so give the connection back now
    await hub.connect(ws, workspace_id)
    try:
        while True:
            try:
                # The dashboard sends nothing we need; this notices a closed tab.
                await asyncio.wait_for(ws.receive_text(), timeout=RECHECK_SECONDS)
            except TimeoutError:
                if not session_still_valid(db, user_id, token_version):
                    hub.disconnect(ws)
                    await ws.close(code=WS_UNAUTHORIZED)
                    return
    except WebSocketDisconnect:
        hub.disconnect(ws)
