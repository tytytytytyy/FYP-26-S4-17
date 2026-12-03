"""Tests for sender.py and send_batch, using a pretend backend instead of a real one."""

import requests

from buffer import DiskBuffer
from sender import REJECTED, SENT, TRY_LATER, BackendClient
from sensor import send_batch


class FakeReply:
    def __init__(self, status_code):
        self.status_code = status_code
        self.text = ""

    def json(self):
        return {"received": 1, "duplicates": 0}


class FakeBackend:
    """Pretends to be requests.Session. Remembers every request it gets."""

    def __init__(self, status_code=202, down=False):
        self.status_code = status_code
        self.down = down
        self.requests = []

    def post(self, url, json, headers, timeout):
        if self.down:
            raise requests.ConnectionError("backend is off")
        self.requests.append({"url": url, "json": json, "headers": headers})
        return FakeReply(self.status_code)


def test_flows_are_sent_with_the_sensor_key():
    backend = FakeBackend()
    client = BackendClient("http://localhost:8000", "my-key", session=backend)

    assert client.send_flows([{"flow_id": "a"}]) == SENT
    sent = backend.requests[0]
    assert sent["url"] == "http://localhost:8000/api/flows"
    assert sent["headers"] == {"X-Sensor-Key": "my-key"}
    assert sent["json"] == {"flows": [{"flow_id": "a"}]}


def test_replies_are_understood():
    for status, expected in [(401, TRY_LATER), (500, TRY_LATER), (422, REJECTED), (413, REJECTED)]:
        client = BackendClient("http://x", "k", session=FakeBackend(status))
        assert client.send_flows([{}]) == expected


def test_heartbeat_body():
    backend = FakeBackend(status_code=200)
    client = BackendClient("http://x", "k", session=backend, interface="enp0s3")
    assert client.send_heartbeat("0.1.0", 7) is True
    assert backend.requests[0]["url"] == "http://x/api/sensors/heartbeat"
    assert backend.requests[0]["json"] == {
        "version": "0.1.0",
        "buffered_flows": 7,
        "interface": "enp0s3",
    }


def test_batch_is_buffered_when_backend_is_down(tmp_path):
    buffer = DiskBuffer(tmp_path)
    client = BackendClient("http://x", "k", session=FakeBackend(down=True))
    send_batch(client, buffer, [{"flow_id": "a"}])
    assert buffer.count_flows() == 1


def test_buffer_is_resent_first_when_backend_comes_back(tmp_path):
    buffer = DiskBuffer(tmp_path)
    buffer.save([{"flow_id": "old"}])

    backend = FakeBackend()
    send_batch(BackendClient("http://x", "k", session=backend), buffer, [{"flow_id": "new"}])

    sent_ids = [r["json"]["flows"][0]["flow_id"] for r in backend.requests]
    assert sent_ids == ["old", "new"]
    assert buffer.count_flows() == 0
