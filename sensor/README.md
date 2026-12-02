# Sensor agent (package B)

Watches network traffic, groups packets into flows with CICFlowMeter, turns each flow into
the agreed flow record (`docs/formats.md` section 1) with the ML team's `FlowMapper`, and
sends batches to the backend. Only flow records leave the network, never packet contents.

| File | Job |
| --- | --- |
| `sensor.py` | Start here. Main loop: batch every 2 s or 100 flows, heartbeat every 30 s |
| `config.py` | Reads settings from `.env` or environment variables |
| `flow_builder.py` | Raw cicflowmeter flow to API flow record (uses `ml/ids_ml` FlowMapper) |
| `sender.py` | `POST /api/flows` and `POST /api/sensors/heartbeat` with `X-Sensor-Key` |
| `buffer.py` | Saves unsent batches in `buffer/` and resends them oldest first |
| `fake_flows.py` | Made-up flows for testing on Windows (no capture) |
| `capture.py` | Live capture with cicflowmeter 0.4.1 (Linux only, needs root) |

## Fake mode (Windows or Linux, no capture)

```powershell
cd sensor
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
pytest
python sensor.py --fake
```

## Live mode (Ubuntu VM)

```bash
sudo apt install -y python3-venv libpcap-dev tcpreplay
cd sensor
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-live.txt
cp .env.example .env        # set BACKEND_URL, SENSOR_KEY, SENSOR_INTERFACE
sudo .venv/bin/python sensor.py
```

Test without an attacker machine by replaying a CIC-IDS2017 capture onto the watched card:

```bash
sudo tcpreplay -i enp0s8 --mbps 10 Wednesday-workingHours.pcap
```

Settings: `BACKEND_URL`, `SENSOR_KEY`, `SENSOR_INTERFACE`, `BUFFER_FOLDER` (default `sensor/buffer`).
A flow is handed over once it has been quiet for 10 s or has run for 120 s (see `capture.py`).
