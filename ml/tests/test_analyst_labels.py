import numpy as np
import pandas as pd
import pytest

from ids_ml import FEATURE_COLUMNS
from ids_ml.analyst_labels import (
    BENIGN_POSITIVE,
    FALSE_POSITIVE,
    TRUE_POSITIVE,
    UNKNOWN_ATTACK_LABEL,
    AnalystLabels,
    label_for_disposition,
    labels_from_dispositions,
)


def test_a_true_positive_keeps_its_attack_category():
    assert label_for_disposition(TRUE_POSITIVE, "DoS Hulk") == "DoS Hulk"


@pytest.mark.parametrize("category", [None, "", "   ", "Unknown", "unknown"])
def test_a_true_positive_without_a_category_becomes_unknown_attack(category):
    assert label_for_disposition(TRUE_POSITIVE, category) == UNKNOWN_ATTACK_LABEL


@pytest.mark.parametrize("disposition", [FALSE_POSITIVE, BENIGN_POSITIVE])
def test_false_and_benign_positives_become_benign(disposition):
    # The category the model guessed is wrong or harmless here, so it must not be learned.
    assert label_for_disposition(disposition, "PortScan") == "BENIGN"
    assert label_for_disposition(disposition, None) == "BENIGN"


def test_an_unknown_disposition_is_refused():
    with pytest.raises(ValueError, match="Disposition must be"):
        label_for_disposition("Close", "Bot")


def test_labels_from_dispositions_keeps_the_order():
    labels = labels_from_dispositions(
        [TRUE_POSITIVE, FALSE_POSITIVE, TRUE_POSITIVE],
        ["Bot", "Bot", None],
    )

    assert labels.tolist() == ["Bot", "BENIGN", UNKNOWN_ATTACK_LABEL]
    assert labels.name == "Label"


def test_labels_from_dispositions_needs_one_category_per_disposition():
    with pytest.raises(ValueError, match="same length"):
        labels_from_dispositions([TRUE_POSITIVE], [])


def make_features(rows):
    return pd.DataFrame(np.zeros((rows, len(FEATURE_COLUMNS))), columns=FEATURE_COLUMNS)


def test_analyst_labels_counts_each_label():
    labels = pd.Series(["BENIGN", "Bot", "BENIGN"], name="Label")

    analyst = AnalystLabels(make_features(3), labels)

    assert len(analyst) == 3
    assert analyst.counts() == {"BENIGN": 2, "Bot": 1}


def test_analyst_labels_needs_one_label_per_flow():
    with pytest.raises(ValueError, match="same length"):
        AnalystLabels(make_features(2), pd.Series(["BENIGN"], name="Label"))
