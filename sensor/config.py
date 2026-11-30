"""Settings for the sensor, read from environment variables or from sensor/.env.

Nothing secret is written in the code. The sensor key lives in .env, which git ignores.
"""

import os
from pathlib import Path

SENSOR_FOLDER = Path(__file__).resolve().parent
VERSION = "0.1.0"


def load_dotenv(path: Path) -> None:
    """Copy KEY=VALUE lines from a .env file into the environment.

    A variable that is already set (for example in the terminal) wins over the file.
    """
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


load_dotenv(SENSOR_FOLDER / ".env")

BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000").rstrip("/")
SENSOR_KEY = os.getenv("SENSOR_KEY", "")
INTERFACE = os.getenv("SENSOR_INTERFACE", "eth0")
BUFFER_FOLDER = Path(os.getenv("BUFFER_FOLDER", str(SENSOR_FOLDER / "buffer")))

# Timings and sizes agreed in docs/formats.md
SEND_EVERY_SECONDS = 2
SEND_AT_FLOWS = 100
HEARTBEAT_EVERY_SECONDS = 30
