"""Sensor agent (package B). Start here.

    python sensor.py --fake     made-up flows, works on Windows (no capture)
    python sensor.py --fake --attacks   same, but 1 in 6 flows is a real attack, so alerts appear
    sudo python sensor.py       live capture on SENSOR_INTERFACE (Ubuntu only)

What it does, in a loop:
1. Takes finished flows from the capture (or the fake generator).
2. Converts each one to the agreed flow record (flow_builder.py).
3. Every 2 seconds or 100 flows, sends them to POST /api/flows (sender.py).
4. If sending fails, saves the batch to disk and resends it later (buffer.py).
5. Every 30 seconds, sends a heartbeat so the dashboard shows the sensor as Online.

Only these flow records leave the network: no packet contents are ever sent.
"""

import argparse
import queue
import time

import config
from buffer import DiskBuffer
from flow_builder import FeatureMappingError, build_flow
from sender import REJECTED, SENT, BackendClient


def send_batch(client: BackendClient, buffer: DiskBuffer, flows: list[dict]) -> None:
    """Send a new batch, but always send older buffered batches first."""
    # 1. Resend the buffer, oldest first. Stop at the first failure.
    for path in buffer.files():
        result = client.send_flows(buffer.load(path))
        if result == SENT or result == REJECTED:
            buffer.remove(path)  # done with it (a rejected batch would fail forever)
        else:
            break

    # 2. If older batches are still waiting, queue this one behind them to keep the order.
    if buffer.files():
        buffer.save(flows)
        print(f"[buffer] backend down, saved {len(flows)} flows to disk")
        return

    # 3. Otherwise send the new batch now.
    if client.send_flows(flows) not in (SENT, REJECTED):
        buffer.save(flows)
        print(f"[buffer] backend down, saved {len(flows)} flows to disk")


def run(flow_queue: queue.Queue, client: BackendClient, buffer: DiskBuffer, stop_source) -> None:
    """The main loop. Runs until you press Ctrl+C."""
    waiting: list[dict] = []  # converted flows not sent yet
    last_send = time.monotonic()
    last_heartbeat = 0.0  # 0 means "send one straight away"

    try:
        while True:
            # Wait up to half a second for the next finished flow.
            try:
                raw = flow_queue.get(timeout=0.5)
                waiting.append(build_flow(raw))
            except queue.Empty:
                pass
            except FeatureMappingError as error:
                print(f"[skip] flow missing columns the model needs: {error}")

            now = time.monotonic()
            batch_full = len(waiting) >= config.SEND_AT_FLOWS
            time_up = now - last_send >= config.SEND_EVERY_SECONDS
            if waiting and (batch_full or time_up):
                send_batch(client, buffer, waiting)
                waiting = []
                last_send = now

            if now - last_heartbeat >= config.HEARTBEAT_EVERY_SECONDS:
                client.send_heartbeat(config.VERSION, buffer.count_flows())
                last_heartbeat = now
    except KeyboardInterrupt:
        stop_source()
        # Don't lose flows that were about to be sent: save them for next time.
        while not flow_queue.empty():
            try:
                waiting.append(build_flow(flow_queue.get()))
            except FeatureMappingError:
                pass
        if waiting:
            buffer.save(waiting)
        print("\nSensor stopped.")


def main() -> None:
    parser = argparse.ArgumentParser(description="HITL IDS sensor agent")
    parser.add_argument("--fake", action="store_true", help="send made-up flows, no capture")
    parser.add_argument(
        "--attacks", action="store_true", help="with --fake, make about 1 in 6 flows a real attack"
    )
    args = parser.parse_args()
    if args.attacks and not args.fake:
        parser.error("--attacks only works together with --fake")

    if not config.SENSOR_KEY:
        print("Warning: SENSOR_KEY is empty. Put it in sensor/.env (see .env.example).")

    flow_queue: queue.Queue = queue.Queue()
    if args.fake:
        from fake_flows import start_fake_flows

        stop_source = start_fake_flows(flow_queue, attack_share=1 / 6 if args.attacks else 0.0)
    else:
        from capture import start_live_capture

        stop_source = start_live_capture(flow_queue, config.INTERFACE)

    print(f"Sensor {config.VERSION} sending to {config.BACKEND_URL}. Press Ctrl+C to stop.")
    interface = None if args.fake else config.INTERFACE
    client = BackendClient(config.BACKEND_URL, config.SENSOR_KEY, interface=interface)
    run(flow_queue, client, DiskBuffer(config.BUFFER_FOLDER), stop_source)


if __name__ == "__main__":
    main()
