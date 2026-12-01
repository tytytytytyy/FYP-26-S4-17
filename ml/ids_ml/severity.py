"""Severity of an alert, worked out from its attack category and the model's confidence.

The PRD only says that severity is set from the attack category and the confidence score,
and that the exact rules are decided later. The table below is a placeholder so the
pipeline works from end to end. When the team agrees the real rules, change
DEFAULT_CATEGORY_LEVELS (or pass another table to SeverityRules); nothing else needs to move.
"""

import re
from collections.abc import Mapping

# From least to most serious. The position in this tuple is used to move a level up or down.
LEVELS = ("Low", "Medium", "High", "Critical")

# Base level for each CIC-IDS2017 attack label (the starting point before confidence is used).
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

    A flow with no category (an anomaly) or a category that is not in the table starts at
    `default_level`.
    """

    def __init__(
        self,
        category_levels: Mapping[str, str] = DEFAULT_CATEGORY_LEVELS,
        default_level: str = "Medium",
        high_confidence: float = 0.9,
        low_confidence: float = 0.6,
        confidence_cap: str = "High",
    ):
        # Check the settings first, so a typo such as "Hgih" fails here and not later.
        for level in (*category_levels.values(), default_level, confidence_cap):
            if level not in LEVELS:
                raise ValueError(f"Unknown severity level: {level}")
        if low_confidence >= high_confidence:
            raise ValueError("low_confidence must be below high_confidence")

        # Category names are stored in their cleaned form (see _key), and the cap is stored
        # as a position in LEVELS so it can be compared with numbers.
        self._levels = {_key(name): level for name, level in category_levels.items()}
        self._default = default_level
        self._high = high_confidence
        self._low = low_confidence
        self._cap = LEVELS.index(confidence_cap)

    def rate(self, category: str | None, confidence: float) -> str:
        """The severity ("Low" to "Critical") for a category (None for an anomaly) and a confidence."""
        # Step 1: find the starting level. An anomaly (no category) or an unknown category
        # uses the default level.
        base = (
            self._default if category is None else self._levels.get(_key(category), self._default)
        )
        position = LEVELS.index(base)

        # Step 2: move the level using the confidence.
        if confidence >= self._high:
            # Go up one level, but not past the cap. If the starting level is already above
            # the cap (for example Critical), it stays where it is and is never lowered.
            position = min(position + 1, max(position, self._cap))
        elif confidence < self._low:
            # Low confidence: go down one level.
            position -= 1

        # Step 3: keep the position inside the list (it could be -1 after the step above).
        return LEVELS[max(0, min(position, len(LEVELS) - 1))]
