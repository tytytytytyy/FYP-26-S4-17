"""Label the lab replay flows by time window and attacker IP, then count the alerts.

The sensor builds flows from a replayed CIC-IDS2017 capture and stores them in a SQLite
database. This script reads that database (read-only), gives every flow a label and a
replay window, and saves the result as a pickle for retrain_live.py and build_report.py.

Usage: python label_replay.py <sensor.db> <out.pkl>

The window times are UTC wall-clock times copied from replay-times.log for one lab run.
A flow's start_time comes from the sensor clock, so the windows only fit that run. Edit
DAY and WINDOWS if you replay again.
"""

import argparse
import json
import sqlite3

import pandas as pd

DAY = "2026-12-07T"  # the date the replay was run (start_time looks like 2026-12-07T09:57:17...)

# (window name, start, end) in UTC. Names starting with "u-" are the unseen windows that were
# never used for training.
WINDOWS = [
    ("portscan", "09:57:17", "10:07:17"),
    ("bot", "10:07:17", "10:27:19"),
    ("benign", "10:27:19", "10:42:13"),
    ("portscan", "11:09:16", "11:17:46"),
    ("u-portscan", "11:32:13", "11:37:13"),
    ("u-bot", "11:37:13", "11:47:13"),
    ("u-benign", "11:47:13", "11:57:17"),
]
DDOS_END = "09:57:17"  # everything before the first portscan replay is the DDoS run

# Hosts taken from the published description of the CIC-IDS2017 Friday captures.
ATTACKER = "172.16.0.1"
VICTIM = "192.168.10.50"
BOT_C2 = "205.174.165.73"
BOT_HOSTS = {"192.168.10.5", "192.168.10.8", "192.168.10.9", "192.168.10.14", "192.168.10.15"}


def pair_is(src, dst, a, b):
    """Return True when the flow is between hosts a and b, in either direction.

    The sensor can build a flow in the reverse direction, so the order is ignored.
    """
    return {src, dst} == {a, b}


def window_of(start):
    """Return the name of the replay window that a flow start time falls in."""
    t = start.replace(DAY, "")[:8]  # keep only HH:MM:SS
    if t < DDOS_END:
        return "ddos"
    for name, low, high in WINDOWS:
        if low <= t < high:
            return name
    return "after"  # after the last window, these flows are dropped later


def label_of(win, src, dst):
    """Give a flow its label from its window and its IP addresses.

    Attack flows are the ones between the known attacker and victim (or the Bot C2 server
    and an infected host) inside the matching window. Everything else counts as BENIGN.
    """
    if win == "ddos" and pair_is(src, dst, ATTACKER, VICTIM):
        return "DDoS"
    if win in ("portscan", "u-portscan") and pair_is(src, dst, ATTACKER, VICTIM):
        return "PortScan"
    if win in ("bot", "u-bot") and BOT_C2 in (src, dst) and ({src, dst} - {BOT_C2}) & BOT_HOSTS:
        return "Bot"
    return "BENIGN"


def load_flows(con):
    """Read every flow from the database into one DataFrame with its window and label."""
    rows = []
    for pk, raw in con.execute("select id, data from flows"):
        flow = json.loads(raw)
        win = window_of(flow["start_time"])
        record = {
            "pk": pk,
            "win": win,
            "src": flow["src_ip"],
            "dst": flow["dst_ip"],
            "dport": flow["dst_port"],
            "label": label_of(win, flow["src_ip"], flow["dst_ip"]),
        }
        record.update(flow["features"])  # the model features sit in their own dict
        rows.append(record)
    return pd.DataFrame(rows)


def main():
    """Label the flows, mark which ones raised an alert, save the pickle and print counts."""
    parser = argparse.ArgumentParser(description="Label lab replay flows and count alerts.")
    parser.add_argument("db", help="sensor SQLite database (opened read-only)")
    parser.add_argument("out", help="where to write the labelled flows (pickle)")
    args = parser.parse_args()

    con = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
    df = load_flows(con)
    alerts = pd.read_sql(
        "select flow_pk, detection_type, attack_category as category from alerts", con
    )
    df["alerted"] = df.pk.isin(set(alerts.flow_pk))
    df.to_pickle(args.out)

    print("flows", len(df), "alerts", len(alerts))
    by_group = df.groupby(["win", "label"]).agg(flows=("pk", "size"), alerted=("alerted", "sum"))
    print(by_group.to_string())
    print(alerts.groupby(["detection_type", "category"], dropna=False).size().to_string())


if __name__ == "__main__":
    main()
