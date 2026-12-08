"""Custom detection rules (UC-SU-40 to 43): which fields a condition can use, and matching a flow.

A condition compares one flow field with a value, for example dst_port equals 22. A rule joins its
conditions with AND ("all") or OR ("any"). The rule form, the API checks and the alerting step all
use the tables below, so a new field or operator only has to be added here.
"""

import math
from ipaddress import ip_address, ip_network
from typing import Any

IP_FIELDS = {"src_ip": "Source IP", "dst_ip": "Destination IP"}
# Field: (label, lowest allowed value, highest allowed value or None, whole numbers only)
NUMBER_FIELDS: dict[str, tuple[str, float, float | None, bool]] = {
    "src_port": ("Source port", 0, 65535, True),
    "dst_port": ("Destination port", 0, 65535, True),
    "protocol": ("Protocol number", 0, 255, True),
    "total_bytes": ("Bytes", 0, None, True),
    "duration_ms": ("Duration (ms)", 0, None, False),
}

IP_OPERATORS = ("equals", "not_equals", "in_subnet")
NUMBER_OPERATORS = ("equals", "not_equals", "greater_than", "less_than", "in_range")


def check_condition(field: str, operator: str, value: str, value_to: str | None) -> tuple[str, str | None]:
    """Checks one condition and returns its value(s) in a standard form. Raises ValueError if bad."""
    if field in IP_FIELDS:
        label = IP_FIELDS[field]
        if operator not in IP_OPERATORS:
            raise ValueError(f"{label} can only use equals, not equals or in subnet")
        try:
            if operator == "in_subnet":
                return str(ip_network(value, strict=False)), None
            return str(ip_address(value)), None
        except ValueError:
            kind = 'an IP range like "10.0.0.0/24"' if operator == "in_subnet" else 'an IP like "10.0.0.5"'
            raise ValueError(f"{label} must be {kind}") from None

    if field not in NUMBER_FIELDS:
        raise ValueError(f"Unknown field {field!r}")
    label, low, high, whole = NUMBER_FIELDS[field]
    if operator not in NUMBER_OPERATORS:
        raise ValueError(f"{label} cannot use {operator.replace('_', ' ')}")

    def number(raw: str | None) -> float:
        try:
            num = float(raw) if raw not in (None, "") else math.nan
        except ValueError:
            num = math.nan
        if not math.isfinite(num) or (whole and not num.is_integer()):
            raise ValueError(f"{label} must be a {'whole ' if whole else ''}number")
        if num < low or (high is not None and num > high):
            limit = f"between {low:g} and {high:g}" if high is not None else f"{low:g} or more"
            raise ValueError(f"{label} must be {limit}")
        return num

    def text(num: float) -> str:
        return str(int(num)) if whole else f"{num:g}"

    first = number(value)
    if operator != "in_range":
        return text(first), None
    second = number(value_to)
    if second < first:
        raise ValueError(f"{label}: the second value of the range must not be below the first")
    return text(first), text(second)


def _condition_matches(condition: dict, flow: dict[str, Any]) -> bool:
    field, operator, value = condition["field"], condition["operator"], condition["value"]
    raw = flow.get(field)
    if raw is None:
        return False
    if field in IP_FIELDS:
        try:
            ip = ip_address(raw)
            if operator == "in_subnet":
                return ip in ip_network(value, strict=False)
            same = ip == ip_address(value)
        except ValueError:
            return False
        return same if operator == "equals" else not same

    got, want = float(raw), float(value)
    if operator == "equals":
        return got == want
    if operator == "not_equals":
        return got != want
    if operator == "greater_than":
        return got > want
    if operator == "less_than":
        return got < want
    return want <= got <= float(condition["value_to"])  # in_range, both ends included


def rule_matches(rule: Any, flow: dict[str, Any]) -> bool:
    """True if the flow (as saved by POST /api/flows) meets the rule's conditions."""
    results = (_condition_matches(c, flow) for c in rule.conditions)
    return all(results) if rule.match == "all" else any(results)
