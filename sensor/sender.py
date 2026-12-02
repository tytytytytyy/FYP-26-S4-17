"""Talks to the backend: sends flow batches and heartbeats with the sensor key."""

import requests

# What the backend's reply means for the batch we just sent
SENT = "sent"  # 202: the backend has it
TRY_LATER = "try_later"  # backend down, busy, or key not accepted yet: keep it in the buffer
REJECTED = "rejected"  # 413 or 422: the batch itself is wrong, retrying will not help


class BackendClient:
    def __init__(self, backend_url: str, sensor_key: str, session=None, interface=None):
        self.backend_url = backend_url
        self.interface = interface  # shown on the Sensors page; None in fake mode
        self.headers = {"X-Sensor-Key": sensor_key}
        # A Session reuses one connection. Tests pass in a fake one instead.
        self.session = session or requests.Session()

    def send_flows(self, flows: list[dict]) -> str:
        """POST /api/flows. Returns SENT, TRY_LATER or REJECTED."""
        try:
            reply = self.session.post(
                f"{self.backend_url}/api/flows",
                json={"flows": flows},
                headers=self.headers,
                timeout=5,
            )
        except requests.RequestException as error:
            print(f"[send] backend not reachable: {error.__class__.__name__}")
            return TRY_LATER

        if reply.status_code == 202:
            print(f"[send] {len(flows)} flows sent -> {reply.json()}")
            return SENT
        if reply.status_code == 401:
            print("[send] 401: the backend does not know this sensor key. Check SENSOR_KEY.")
            return TRY_LATER
        if reply.status_code in (413, 422):
            print(f"[send] {reply.status_code}: backend refused the batch: {reply.text[:300]}")
            return REJECTED
        print(f"[send] unexpected reply {reply.status_code}, will try again later")
        return TRY_LATER

    def send_heartbeat(self, version: str, buffered_flows: int) -> bool:
        """POST /api/sensors/heartbeat, so the dashboard shows this sensor as Online."""
        try:
            reply = self.session.post(
                f"{self.backend_url}/api/sensors/heartbeat",
                json={
                    "version": version,
                    "buffered_flows": buffered_flows,
                    "interface": self.interface,
                },
                headers=self.headers,
                timeout=5,
            )
        except requests.RequestException:
            print("[heartbeat] backend not reachable")
            return False
        print(f"[heartbeat] {reply.status_code}, {buffered_flows} flows waiting in buffer")
        return reply.status_code == 200
