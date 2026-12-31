"""Checks the real cicflowmeter keeps the attacker as the source IP.

cicflowmeter 0.4.1 swapped src_ip and dst_ip, so a live scan showed the victim as the
attacker. 0.4.2 fixes that. These tests feed hand-made packets into the same FlowSession
that capture.py uses, so they need cicflowmeter (`pip install -r requirements-live.txt`).
They are skipped where it is not installed.
"""

import os

import pytest

pytest.importorskip("cicflowmeter")

from cicflowmeter.flow_session import FlowSession
from scapy.layers.inet import IP, TCP, UDP

from flow_builder import build_flow

ATTACKER = "10.0.2.15"
VICTIM = "10.0.2.4"


class ListWriter:
    """Collects the flows cicflowmeter would normally write to a CSV."""

    def __init__(self):
        self.rows = []

    def write(self, data: dict) -> None:
        self.rows.append(data)


def run_session(packets) -> dict:
    """Feeds packets through a FlowSession set up like capture.py and returns the one flow."""
    session = FlowSession(output_mode="csv", output=os.devnull)  # works on Windows too
    session.output_writer = ListWriter()
    for packet in packets:
        session.process(packet)
    assert len(session.flows) == 1
    flow = next(iter(session.flows.values()))
    # capture.py's collector reads these to hand flows over early (the 240 s fix)
    assert float(flow.latest_timestamp) >= float(flow.start_timestamp)
    assert flow.duration >= 0
    return flow.get_data()


def tcp_scan_packets():
    """Attacker sends a SYN to port 80, the victim answers SYN-ACK."""
    syn = IP(src=ATTACKER, dst=VICTIM) / TCP(sport=54321, dport=80, flags="S")
    syn.time = 1767225600.0
    syn_ack = IP(src=VICTIM, dst=ATTACKER) / TCP(sport=80, dport=54321, flags="SA")
    syn_ack.time = 1767225600.01
    return [syn, syn_ack]


def test_tcp_flow_keeps_attacker_as_source():
    raw = run_session(tcp_scan_packets())
    assert raw["src_ip"] == ATTACKER
    assert raw["dst_ip"] == VICTIM
    assert raw["src_port"] == 54321
    assert raw["dst_port"] == 80


def test_udp_flow_keeps_sender_as_source():
    packet = IP(src=ATTACKER, dst=VICTIM) / UDP(sport=40000, dport=53)
    packet.time = 1767225600.0
    raw = run_session([packet])
    assert raw["src_ip"] == ATTACKER
    assert raw["dst_ip"] == VICTIM
    assert raw["dst_port"] == 53


def test_real_cicflowmeter_flow_maps_to_all_model_columns():
    flow = build_flow(run_session(tcp_scan_packets()))
    assert flow["src_ip"] == ATTACKER
    assert flow["dst_port"] == 80
    assert flow["protocol"] == 6
    assert len(flow["features"]) == 76