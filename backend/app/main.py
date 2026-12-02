from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.routers.auth import router as auth_router
from app.routers.model import router as model_router
from app.schemas import FlowBatch, FlowBatchResult, Heartbeat

app = FastAPI(title="HITL IDS API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins.split(","),
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router)
app.include_router(model_router)


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/flows", status_code=202)
def ingest_flows(batch: FlowBatch) -> FlowBatchResult:
    """Placeholder for package B (ingest API). Checks X-Sensor-Key and stores flows later."""
    return FlowBatchResult(received=len(batch.flows))


@app.post("/api/sensors/heartbeat")
def heartbeat(beat: Heartbeat) -> dict:
    """Placeholder for package B. Updates the sensor's last_seen later."""
    return {"status": "ok"}


class AlertHub:
    """Keeps the open dashboard connections so new alerts can be pushed to all of them."""

    def __init__(self) -> None:
        self.clients: set[WebSocket] = set()

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.add(ws)

    def disconnect(self, ws: WebSocket) -> None:
        self.clients.discard(ws)

    async def broadcast(self, message: dict) -> None:
        for ws in list(self.clients):
            await ws.send_json(message)


hub = AlertHub()


@app.websocket("/ws/alerts")
async def alerts_socket(ws: WebSocket) -> None:
    """Placeholder for package D. The dashboard listens here for new alerts."""
    await hub.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        hub.disconnect(ws)
