"""Severity of an alert, worked out from its attack category and the model's confidence.

The PRD only says that severity is set from the attack category and the confidence score,
and that the exact rules are decided later. The table below is a placeholder so the
pipeline works from end to end. When the team agrees the real rules, change
DEFAULT_CATEGORY_LEVELS (or pass another table to SeverityRules); nothing else needs to move.
"""

import re
from collections.abc import Mapping

LEVELS = ("Low", "Medium", "High", "Critical")

# Base level for each CIC-IDS2017 attack label.
DEFAULT_CATEGORY_LEVELS: Mapping[str, str] = {
    "Heartbleed": "Critical",
    "Infiltration": "Critical",
    "Bot": "High",
    "DDoS": "High",
    "DoS Hulk": "High",
    "DoS GoldenEye": "High",
    "FTP-Patator": "High",
    "SSH-Patator": "High",
    "Web Attack Sql Injection": "High",
    "DoS slowloris": "Medium",
    "DoS Slowhttptest": "Medium",
    "Web Attack Brute Force": "Medium",
    "Web Attack XSS": "Medium",
    "PortScan": "Low",
}


def _key(label: str) -> str:
    """Lower-case letters and digits only, so odd dashes or spacing in a label do not matter."""
    return re.sub(r"[^a-z0-9]", "", label.lower())


class SeverityRules:
    """Base level from the category, then one level up for high confidence or down for low.

    Confidence can raise a level only as far as `confidence_cap` (High by default), so Critical
    comes from the category table alone. The Random Forest is often very sure of itself, and
    without the cap most known attacks would end up Critical.

    A flow with no category (an anomaly) always gets `default_level`. The anomaly confidence
    is only a rough guide (on the held-back set the highest scores were all normal traffic),
    so it does not move the level. An unknown category also starts at `default_level`.
    """

    def __init__(
        self,
        category_levels: Mapping[str, str] = DEFAULT_CATEGORY_LEVELS,
        default_level: str = "Medium",
        high_confidence: float = 0.9,
        low_confidence: float = 0.6,
        confidence_cap: str = "High",
    ):
        for level in (*category_levels.values(), default_level, confidence_cap):
            if level not in LEVELS:
                raise ValueError(f"Unknown severity level: {level}")
        if low_confidence >= high_confidence:
            raise ValueError("low_confidence must be below high_confidence")
        self._levels = {_key(name): level for name, level in category_levels.items()}
        self._default = default_level
        self._high = high_confidence
        self._low = low_confidence
        self._cap = LEVELS.index(confidence_cap)

    def rate(self, category: str | None, confidence: float) -> str:
        """Severity for a category (None for an anomaly) and a confidence."""
        if category is None:
            return self._default
        base = self._levels.get(_key(category), self._default)
        position = LEVELS.index(base)
        if confidence >= self._high:
            # One level up, but never past the cap. A base already above the cap stays as it is.
            position = min(position + 1, max(position, self._cap))
        elif confidence < self._low:
            position -= 1
        return LEVELS[max(0, min(position, len(LEVELS) - 1))]
