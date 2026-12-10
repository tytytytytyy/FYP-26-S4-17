import queue
import time

import pytest

import fake_flows
from flow_builder import build_flow


def test_every_attack_flow_can_be_built_for_the_backend():
    flows = fake_flows.load_attack_flows()
    assert len(flows) == 200
    for raw in flows:
        built = build_flow(
            {
                **raw,
                "src_ip": "1.1.1.1",
                "dst_ip": "2.2.2.2",
                "src_port": 50000,
                "timestamp": "2026-12-01 18:00:00",
            }
        )
        assert len(built["features"]) == 76


def test_attack_flow_gets_fresh_addresses_and_integer_ports():
    raw = fake_flows.make_attack_flow(fake_flows.load_attack_flows())
    assert raw["src_ip"].startswith("192.168.56.")
    assert isinstance(raw["dst_port"], int) and isinstance(raw["protocol"], int)
    build_flow(raw)  # must not raise


@pytest.mark.parametrize("share, expect_all_attacks", [(1.0, True), (0.0, False)])
def test_attack_share_controls_the_mix(share, expect_all_attacks):
    flow_queue: queue.Queue = queue.Queue()
    stop = fake_flows.start_fake_flows(flow_queue, flows_per_second=200, attack_share=share)
    time.sleep(0.3)
    stop()
    flows = [flow_queue.get_nowait() for _ in range(flow_queue.qsize())]
    assert flows
    # made-up flows have fwd_pkt_len_max 0; every real attack row has a measured value
    attack_like = [f["flow_iat_mean"] != 0 or f["fwd_pkt_len_max"] != 0 for f in flows]
    assert all(attack_like) == expect_all_attacks
