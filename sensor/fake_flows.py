"""Makes up flows that look like cicflowmeter output, so the sensor can run on Windows.

No network capture happens here. Use it to test the backend and the send/buffer logic.
"""

import csv
import random
import threading
import time
from datetime import datetime
from pathlib import Path

from flow_builder import CICFLOWMETER_TIME_FORMAT, mapper

# (destination port, protocol) pairs: HTTPS, HTTP, SSH over TCP and DNS over UDP
SERVICES = [(443, 6), (80, 6), (22, 6), (53, 17)]

# 200 real attack flows from CIC-IDS2017 (PortScan, SSH-Patator, FTP-Patator, DoS Hulk,
# DoS slowloris, DoS GoldenEye), already in cicflowmeter column names and units.
# The made-up flows above never look like an attack, so the model raises no alerts for them.
ATTACK_FLOWS_FILE = Path(__file__).with_name("attack_flows.csv")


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


def load_attack_flows(path: Path = ATTACK_FLOWS_FILE) -> list[dict]:
    """The real attack flows from attack_flows.csv, as raw cicflowmeter dicts."""
    with open(path, newline="") as file:
        rows = list(csv.DictReader(file))
    return [{name: float(value) for name, value in row.items() if name != "attack"} for row in rows]


def make_attack_flow(attack_flows: list[dict]) -> dict:
    """One real attack flow with a fresh time and made-up addresses."""
    raw = dict(random.choice(attack_flows))
    raw["dst_port"] = int(raw["dst_port"])
    raw["protocol"] = int(raw["protocol"])
    raw.update(
        src_ip=f"192.168.56.{random.randint(2, 50)}",
        dst_ip=f"10.0.0.{random.randint(2, 20)}",
        src_port=random.randint(49152, 65535),
        timestamp=datetime.now().strftime(CICFLOWMETER_TIME_FORMAT),
    )
    return raw


def start_fake_flows(flow_queue, flows_per_second: float = 5, attack_share: float = 0.0):
    """Put fake flows into flow_queue in a background thread. Returns a function that stops it.

    attack_share is the share of flows (0 to 1) that are real attack flows, so alerts appear.
    """
    stopped = threading.Event()
    attack_flows = load_attack_flows() if attack_share > 0 else []

    def keep_making_flows():
        while not stopped.is_set():
            if attack_flows and random.random() < attack_share:
                flow_queue.put(make_attack_flow(attack_flows))
            else:
                flow_queue.put(make_fake_flow())
            time.sleep(1 / flows_per_second)

    # daemon=True: the thread stops by itself when the main program ends
    threading.Thread(target=keep_making_flows, daemon=True).start()
    extra = f", {attack_share:.0%} of them real attack flows" if attack_flows else ""
    print(f"[fake] making about {flows_per_second} fake flows per second{extra}")
    return stopped.set
