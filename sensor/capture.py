"""Live capture with cicflowmeter. Only works on Linux (the Ubuntu VM), as root.

This is the only file that needs cicflowmeter, so the rest of the sensor (and fake mode)
runs on Windows without it.

Why there is a "collector" here: on its own, cicflowmeter 0.4.1 only hands over a flow
after it has been quiet for 240 seconds, and only checks every 1000 packets. That is far
too slow for live alerts. So every second we hand over any flow that has been quiet for
FLOW_IDLE_SECONDS, or has been running for FLOW_MAX_SECONDS (120 s, the same flow timeout
CIC-IDS2017 used, so long flows look like the training data).
"""

import threading
import time

FLOW_IDLE_SECONDS = 10
FLOW_MAX_SECONDS = 120


class QueueWriter:
    """cicflowmeter normally writes finished flows to a CSV file. This writer puts them
    into our queue instead, where the sensor's main loop picks them up."""

    def __init__(self, flow_queue):
        self.flow_queue = flow_queue

    def write(self, data: dict) -> None:
        self.flow_queue.put(data)


def start_live_capture(flow_queue, interface: str):
    """Start watching `interface` (for example enp0s8). Returns a function that stops it."""
    # Imported here, not at the top, so Windows never needs cicflowmeter installed.
    from cicflowmeter.flow_session import FlowSession
    from scapy.sendrecv import AsyncSniffer

    # FlowSession groups packets into flows. It insists on an output, so we give it a
    # throwaway CSV and then swap in our QueueWriter.
    session = FlowSession(output_mode="csv", output="/dev/null")
    session.output_writer = QueueWriter(flow_queue)

    # The capture thread and the collector thread both touch session.flows,
    # so only one of them may do it at a time.
    lock = threading.Lock()

    def on_packet(packet):
        with lock:
            session.process(packet)

    def hand_over(only_finished: bool) -> None:
        now = time.time()
        with lock:
            for key, flow in list(session.flows.items()):
                quiet_for = now - float(flow.latest_timestamp)
                if (
                    only_finished
                    and quiet_for < FLOW_IDLE_SECONDS
                    and (flow.duration < FLOW_MAX_SECONDS)
                ):
                    continue
                del session.flows[key]
                try:
                    flow_queue.put(flow.get_data())
                except Exception as error:  # one odd flow must not stop the sensor
                    print(f"[capture] could not read a flow: {error}")

    def collector() -> None:
        while True:
            time.sleep(1)
            hand_over(only_finished=True)

    # Same filter cicflowmeter uses: IPv4/IPv6 TCP and UDP only
    sniffer = AsyncSniffer(
        iface=interface, filter="ip and (tcp or udp)", prn=on_packet, store=False
    )
    sniffer.start()
    time.sleep(1)  # give the capture a moment to fail, e.g. wrong interface or not root
    if sniffer.exception:
        raise SystemExit(f"Capture could not start on {interface}: {sniffer.exception}")
    threading.Thread(target=collector, daemon=True).start()
    print(f"[capture] listening on {interface}")

    def stop() -> None:
        try:
            sniffer.stop()
        except Exception:
            pass  # already stopped
        hand_over(only_finished=False)  # flows still open when you press Ctrl+C

    return stop
