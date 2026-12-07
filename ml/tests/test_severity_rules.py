import pytest

from ids_ml import SeverityRules
from ids_ml.severity import LEVELS


@pytest.fixture
def rules():
    return SeverityRules()


def test_levels_match_the_alert_format():
    assert LEVELS == ("Low", "Medium", "High", "Critical")


def test_base_level_follows_the_category(rules):
    assert rules.rate("Heartbleed", 0.7) == "Critical"
    assert rules.rate("SSH-Patator", 0.7) == "High"
    assert rules.rate("DoS slowloris", 0.7) == "Medium"
    assert rules.rate("PortScan", 0.7) == "Low"


def test_high_confidence_raises_one_level(rules):
    assert rules.rate("PortScan", 0.95) == "Medium"
    assert rules.rate("DoS slowloris", 0.9) == "High"


def test_confidence_alone_never_reaches_critical(rules):
    assert rules.rate("SSH-Patator", 0.99) == "High"
    assert rules.rate("DDoS", 1.0) == "High"
    assert rules.rate("Heartbleed", 0.99) == "Critical"  # Critical from the table itself


def test_cap_can_be_changed():
    assert SeverityRules(confidence_cap="Critical").rate("SSH-Patator", 0.99) == "Critical"


def test_low_confidence_lowers_one_level(rules):
    assert rules.rate("SSH-Patator", 0.55) == "Medium"
    assert rules.rate("DoS slowloris", 0.55) == "Low"


def test_level_stays_inside_the_range(rules):
    assert rules.rate("Heartbleed", 0.99) == "Critical"
    assert rules.rate("PortScan", 0.51) == "Low"


def test_anomaly_is_always_the_default_level(rules):
    # The anomaly confidence is not a reliable guide, so it never moves the level.
    for confidence in (0.5, 0.75, 0.95, 1.0):
        assert rules.rate(None, confidence) == "Medium"


def test_anomaly_level_follows_the_default_setting():
    assert SeverityRules(default_level="Low").rate(None, 0.99) == "Low"


def test_unknown_category_uses_the_default_level(rules):
    assert rules.rate("Some new category", 0.75) == "Medium"


def test_category_names_ignore_case_and_odd_characters(rules):
    # The CIC-IDS2017 CSV writes "Web Attack � Brute Force" with a broken dash.
    assert rules.rate("web attack � brute force", 0.75) == "Medium"
    assert rules.rate("ssh-patator", 0.75) == "High"


def test_custom_table_replaces_the_default():
    custom = SeverityRules({"PortScan": "Critical"})
    assert custom.rate("PortScan", 0.75) == "Critical"
    assert custom.rate("Heartbleed", 0.75) == "Medium"


def test_bad_settings_are_rejected():
    with pytest.raises(ValueError):
        SeverityRules({"PortScan": "Urgent"})
    with pytest.raises(ValueError):
        SeverityRules(high_confidence=0.5, low_confidence=0.6)
