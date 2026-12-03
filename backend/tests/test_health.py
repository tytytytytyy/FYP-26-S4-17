from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_alert_websocket_connects():
    with client.websocket_connect("/ws/alerts") as ws:
        ws.send_text("ping")
