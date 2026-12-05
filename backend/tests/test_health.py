import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.main import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_alert_websocket_rejects_a_missing_token():
    with pytest.raises(WebSocketDisconnect) as closed:
        with client.websocket_connect("/ws/alerts"):
            pass
    assert closed.value.code == 4401
