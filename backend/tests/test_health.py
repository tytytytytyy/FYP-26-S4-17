from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_ingest_accepts_flows():
    flow = {
        "flow_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.9",
        "src_port": 51514,
        "dst_port": 22,
        "protocol": 6,
        "start_time": "2026-12-01T10:00:00Z",
        "duration_ms": 1200.5,
        "total_bytes": 18234,
    }
    response = client.post("/api/flows", json={"flows": [flow]})
    assert response.status_code == 202
    assert response.json() == {"received": 1, "duplicates": 0}


def test_ingest_rejects_bad_flow():
    response = client.post("/api/flows", json={"flows": [{"src_ip": "not-an-ip"}]})
    assert response.status_code == 422


def test_heartbeat():
    response = client.post("/api/sensors/heartbeat", json={"version": "0.1.0", "buffered_flows": 0})
    assert response.status_code == 200


def test_alert_websocket_connects():
    with client.websocket_connect("/ws/alerts") as ws:
        ws.send_text("ping")
