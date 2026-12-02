"""Turns one raw cicflowmeter flow into the flow record the backend expects.

The raw flow has around 80 columns with cicflowmeter's own names. The backend wants the
shape in docs/formats.md section 1: a few identity fields plus "features", which are the
76 CIC-IDS2017 columns the model was trained on. Khalis's FlowMapper does that renaming.
"""

import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

# FlowMapper lives in the ml/ folder of the repo, next to sensor/. This line lets Python
# find it without installing the ml package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "ml"))

from ids_ml import FeatureMappingError, FlowMapper  # noqa: E402

__all__ = ["FeatureMappingError", "build_flow"]

mapper = FlowMapper()

# cicflowmeter writes the start time like "2026-12-01 18:00:00", in the machine's local time.
CICFLOWMETER_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def to_utc_iso(local_time_text: str) -> str:
    """'2026-12-01 18:00:00' (local time) -> '2026-12-01T10:00:00Z' (UTC, for the API)."""
    local_time = datetime.strptime(local_time_text, CICFLOWMETER_TIME_FORMAT)
    utc_time = local_time.astimezone(timezone.utc)  # a time with no zone counts as local
    return utc_time.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_flow(raw: dict) -> dict:
    """One raw cicflowmeter flow -> one flow record for POST /api/flows.

    Raises FeatureMappingError if cicflowmeter left out a column the model needs.
    """
    return {
        "flow_id": str(uuid.uuid4()),  # random ID, so the backend can skip resends
        "src_ip": str(raw["src_ip"]),
        "dst_ip": str(raw["dst_ip"]),
        "src_port": int(raw["src_port"]),
        "dst_port": int(raw["dst_port"]),
        "protocol": int(raw["protocol"]),  # 6 = TCP, 17 = UDP
        "start_time": to_utc_iso(raw["timestamp"]),
        "duration_ms": float(raw["flow_duration"]) * 1000,  # cicflowmeter uses seconds
        "total_bytes": int(raw["totlen_fwd_pkts"] + raw["totlen_bwd_pkts"]),
        "features": mapper.map_row(raw),
    }
