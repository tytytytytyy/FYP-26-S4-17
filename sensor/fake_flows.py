"""Makes up flows that look like cicflowmeter output, so the sensor can run on Windows.

No network capture happens here. Use it to test the backend and the send/buffer logic.
"""

import random
import threading
import time
from datetime import datetime

from flow_builder import CICFLOWMETER_TIME_FORMAT, mapper

# (destination port, protocol) pairs: HTTPS, HTTP, SSH over TCP and DNS over UDP
SERVICES = [(443, 6), (80, 6), (22, 6), (53, 17)]


def make_fake_flow() -> dict:
    """One made-up flow with every column cicflowmeter would give."""
    dst_port, protocol = random.choice(SERVICES)
    fwd_packets = random.randint(1, 40)
    bwd_packets = random.randint(0, 40)
    fwd_bytes = fwd_packets * random.randint(40, 1400)
    bwd_bytes = bwd_packets * random.randint(40, 1400)
    duration = random.uniform(0.01, 5.0)  # seconds, like cicflowmeter

    raw = {
        "src_ip": f"192.168.56.{random.randint(2, 50)}",
        "dst_ip": f"10.0.0.{random.randint(2, 20)}",
        "src_port": random.randint(49152, 65535),
        "dst_port": dst_port,
        "protocol": protocol,
        "timestamp": datetime.now().strftime(CICFLOWMETER_TIME_FORMAT),
        "flow_duration": duration,
        "tot_fwd_pkts": fwd_packets,
        "tot_bwd_pkts": bwd_packets,
        "totlen_fwd_pkts": fwd_bytes,
        "totlen_bwd_pkts": bwd_bytes,
        "flow_byts_s": (fwd_bytes + bwd_bytes) / duration,
        "flow_pkts_s": (fwd_packets + bwd_packets) / duration,
    }
    # Every other column the model needs is set to 0, which is enough for testing.
    for column in mapper.missing_columns(raw):
        raw[column] = 0.0
    return raw


def start_fake_flows(flow_queue, flows_per_second: float = 5):
    """Put fake flows into flow_queue in a background thread. Returns a function that stops it."""
    stopped = threading.Event()

    def keep_making_flows():
        while not stopped.is_set():
            flow_queue.put(make_fake_flow())
            time.sleep(1 / flows_per_second)

    # daemon=True: the thread stops by itself when the main program ends
    threading.Thread(target=keep_making_flows, daemon=True).start()
    print(f"[fake] making about {flows_per_second} fake flows per second")
    return stopped.set
