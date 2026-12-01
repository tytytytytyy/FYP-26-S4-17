"""Feature names the model uses, and how the sensor's CICFlowMeter columns map to them.

The model is trained on CIC-IDS2017, so its feature names follow the headers of that
dataset. The sensor runs the Python cicflowmeter (0.4.1), which names the same
measurements differently and reports times in seconds, while CIC-IDS2017 uses
microseconds. COLUMN_SPECS is the one place that records both differences.

A "flow" is one network connection, summed up as numbers (how long it lasted, how many packets
and bytes each side sent, and so on). In the names below, "Fwd" means forward (from the computer
that started the connection), "Bwd" means backward (the reply), and "IAT" is the gap between
two packets.

Two CIC-IDS2017 columns are left out on purpose:
- "Destination Port" is sent as dst_port on the flow itself. The model does not use it,
  so it cannot just memorise which ports the training attacks used.
- "Fwd Header Length.1" is an exact copy of "Fwd Header Length" in the dataset.
"""

from typing import NamedTuple

SECONDS_TO_MICROSECONDS = 1_000_000.0


class ColumnSpec(NamedTuple):
    """How one model input is built from one cicflowmeter column."""

    source: str  # column name in the cicflowmeter output
    target: str  # column name in CIC-IDS2017
    scale: float = 1.0  # multiply the source value by this to get the dataset unit


_US = SECONDS_TO_MICROSECONDS  # short name, so the table below stays easy to read

# One line per model input. Only the time columns have a scale (seconds to microseconds);
# counts, sizes and flags are already in the same unit in both sources.
# The order of this table is the order the model expects its inputs in.

COLUMN_SPECS: tuple[ColumnSpec, ...] = (
    ColumnSpec("flow_duration", "Flow Duration", _US),
    ColumnSpec("tot_fwd_pkts", "Total Fwd Packets"),
    ColumnSpec("tot_bwd_pkts", "Total Backward Packets"),
    ColumnSpec("totlen_fwd_pkts", "Total Length of Fwd Packets"),
    ColumnSpec("totlen_bwd_pkts", "Total Length of Bwd Packets"),
    ColumnSpec("fwd_pkt_len_max", "Fwd Packet Length Max"),
    ColumnSpec("fwd_pkt_len_min", "Fwd Packet Length Min"),
    ColumnSpec("fwd_pkt_len_mean", "Fwd Packet Length Mean"),
    ColumnSpec("fwd_pkt_len_std", "Fwd Packet Length Std"),
    ColumnSpec("bwd_pkt_len_max", "Bwd Packet Length Max"),
    ColumnSpec("bwd_pkt_len_min", "Bwd Packet Length Min"),
    ColumnSpec("bwd_pkt_len_mean", "Bwd Packet Length Mean"),
    ColumnSpec("bwd_pkt_len_std", "Bwd Packet Length Std"),
    ColumnSpec("flow_byts_s", "Flow Bytes/s"),
    ColumnSpec("flow_pkts_s", "Flow Packets/s"),
    ColumnSpec("flow_iat_mean", "Flow IAT Mean", _US),
    ColumnSpec("flow_iat_std", "Flow IAT Std", _US),
    ColumnSpec("flow_iat_max", "Flow IAT Max", _US),
    ColumnSpec("flow_iat_min", "Flow IAT Min", _US),
    ColumnSpec("fwd_iat_tot", "Fwd IAT Total", _US),
    ColumnSpec("fwd_iat_mean", "Fwd IAT Mean", _US),
    ColumnSpec("fwd_iat_std", "Fwd IAT Std", _US),
    ColumnSpec("fwd_iat_max", "Fwd IAT Max", _US),
    ColumnSpec("fwd_iat_min", "Fwd IAT Min", _US),
    ColumnSpec("bwd_iat_tot", "Bwd IAT Total", _US),
    ColumnSpec("bwd_iat_mean", "Bwd IAT Mean", _US),
    ColumnSpec("bwd_iat_std", "Bwd IAT Std", _US),
    ColumnSpec("bwd_iat_max", "Bwd IAT Max", _US),
    ColumnSpec("bwd_iat_min", "Bwd IAT Min", _US),
    ColumnSpec("fwd_psh_flags", "Fwd PSH Flags"),
    ColumnSpec("bwd_psh_flags", "Bwd PSH Flags"),
    ColumnSpec("fwd_urg_flags", "Fwd URG Flags"),
    ColumnSpec("bwd_urg_flags", "Bwd URG Flags"),
    ColumnSpec("fwd_header_len", "Fwd Header Length"),
    ColumnSpec("bwd_header_len", "Bwd Header Length"),
    ColumnSpec("fwd_pkts_s", "Fwd Packets/s"),
    ColumnSpec("bwd_pkts_s", "Bwd Packets/s"),
    ColumnSpec("pkt_len_min", "Min Packet Length"),
    ColumnSpec("pkt_len_max", "Max Packet Length"),
    ColumnSpec("pkt_len_mean", "Packet Length Mean"),
    ColumnSpec("pkt_len_std", "Packet Length Std"),
    ColumnSpec("pkt_len_var", "Packet Length Variance"),
    ColumnSpec("fin_flag_cnt", "FIN Flag Count"),
    ColumnSpec("syn_flag_cnt", "SYN Flag Count"),
    ColumnSpec("rst_flag_cnt", "RST Flag Count"),
    ColumnSpec("psh_flag_cnt", "PSH Flag Count"),
    ColumnSpec("ack_flag_cnt", "ACK Flag Count"),
    ColumnSpec("urg_flag_cnt", "URG Flag Count"),
    # cicflowmeter fills cwr_flag_count with the fwd URG count, so this column does not
    # measure CWE the way the dataset does. Keep an eye on it when comparing live and
    # dataset values.
    ColumnSpec("cwr_flag_count", "CWE Flag Count"),
    ColumnSpec("ece_flag_cnt", "ECE Flag Count"),
    ColumnSpec("down_up_ratio", "Down/Up Ratio"),
    ColumnSpec("pkt_size_avg", "Average Packet Size"),
    ColumnSpec("fwd_seg_size_avg", "Avg Fwd Segment Size"),
    ColumnSpec("bwd_seg_size_avg", "Avg Bwd Segment Size"),
    ColumnSpec("fwd_byts_b_avg", "Fwd Avg Bytes/Bulk"),
    ColumnSpec("fwd_pkts_b_avg", "Fwd Avg Packets/Bulk"),
    ColumnSpec("fwd_blk_rate_avg", "Fwd Avg Bulk Rate"),
    ColumnSpec("bwd_byts_b_avg", "Bwd Avg Bytes/Bulk"),
    ColumnSpec("bwd_pkts_b_avg", "Bwd Avg Packets/Bulk"),
    ColumnSpec("bwd_blk_rate_avg", "Bwd Avg Bulk Rate"),
    ColumnSpec("subflow_fwd_pkts", "Subflow Fwd Packets"),
    ColumnSpec("subflow_fwd_byts", "Subflow Fwd Bytes"),
    ColumnSpec("subflow_bwd_pkts", "Subflow Bwd Packets"),
    ColumnSpec("subflow_bwd_byts", "Subflow Bwd Bytes"),
    ColumnSpec("init_fwd_win_byts", "Init_Win_bytes_forward"),
    ColumnSpec("init_bwd_win_byts", "Init_Win_bytes_backward"),
    ColumnSpec("fwd_act_data_pkts", "act_data_pkt_fwd"),
    ColumnSpec("fwd_seg_size_min", "min_seg_size_forward"),
    ColumnSpec("active_mean", "Active Mean", _US),
    ColumnSpec("active_std", "Active Std", _US),
    ColumnSpec("active_max", "Active Max", _US),
    ColumnSpec("active_min", "Active Min", _US),
    ColumnSpec("idle_mean", "Idle Mean", _US),
    ColumnSpec("idle_std", "Idle Std", _US),
    ColumnSpec("idle_max", "Idle Max", _US),
    ColumnSpec("idle_min", "Idle Min", _US),
)

# The order the model expects its inputs in.
FEATURE_COLUMNS: tuple[str, ...] = tuple(spec.target for spec in COLUMN_SPECS)

# Columns of the CIC-IDS2017 CSVs that are dropped before training (see module docstring).
DATASET_DROP_COLUMNS: tuple[str, ...] = ("Destination Port", "Fwd Header Length.1")
