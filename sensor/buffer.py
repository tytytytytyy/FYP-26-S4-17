"""Keeps unsent batches on disk while the backend is unreachable.

Each batch is one JSON file in the buffer folder. File names start with the time they
were saved, so sorting the names gives oldest first, and the oldest is resent first.
"""

import json
import time
from pathlib import Path


class DiskBuffer:
    def __init__(self, folder: Path):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def save(self, flows: list[dict]) -> None:
        """Write one batch to a new file."""
        path = self.folder / f"batch-{time.time_ns()}.json"
        temp_path = path.with_suffix(".tmp")
        # Write to a .tmp file first, then rename. If the power goes off halfway,
        # we are left with a .tmp file that is ignored, never a broken batch.
        temp_path.write_text(json.dumps({"flows": flows}), encoding="utf-8")
        temp_path.replace(path)

    def files(self) -> list[Path]:
        """All saved batches, oldest first."""
        return sorted(self.folder.glob("batch-*.json"))

    def load(self, path: Path) -> list[dict]:
        return json.loads(path.read_text(encoding="utf-8"))["flows"]

    def remove(self, path: Path) -> None:
        path.unlink()

    def count_flows(self) -> int:
        """How many flows are waiting. Sent in every heartbeat."""
        return sum(len(self.load(path)) for path in self.files())
