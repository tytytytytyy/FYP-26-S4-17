import pytest

from ids_ml.deploy_gate import DeployGate, GateOutcome
from ids_ml.metrics import CategoryResult, MetricsResult


def report(precision=0.97, recall=0.99, fpr=0.01, **category_recall):
    """A metrics dictionary in the same shape as MetricsResult.to_dict()."""
    return {
        "precision": precision,
        "recall": recall,
        "false_positive_rate": fpr,
        "per_category": {name: {"recall": value} for name, value in category_recall.items()},
    }


def names(changes):
    return [change.name for change in changes]


def test_one_metric_better_and_none_worse_is_auto_approved():
    result = DeployGate().decide(report(), report(precision=0.98))

    assert result.outcome is GateOutcome.AUTO_APPROVED
    assert result.deploy is True
    assert names(result.improved) == ["precision"]
    assert result.worsened == ()


def test_identical_metrics_are_no_change():
    result = DeployGate().decide(report(DDoS=0.99), report(DDoS=0.99))

    assert result.outcome is GateOutcome.NO_CHANGE
    assert result.deploy is False
    assert result.improved == () and result.worsened == ()


def test_one_metric_worse_holds_the_model_even_if_others_improve():
    result = DeployGate().decide(report(), report(precision=0.96, recall=0.995))

    assert result.outcome is GateOutcome.HELD
    assert result.deploy is False
    assert names(result.worsened) == ["precision"]
    assert names(result.improved) == ["recall"]
    change = result.worsened[0]
    assert (change.before, change.after) == (0.97, 0.96)


def test_false_positive_rate_going_up_is_worse_and_going_down_is_better():
    gate = DeployGate()

    assert gate.decide(report(fpr=0.01), report(fpr=0.02)).outcome is GateOutcome.HELD
    lower = gate.decide(report(fpr=0.01), report(fpr=0.005))
    assert lower.outcome is GateOutcome.AUTO_APPROVED
    assert names(lower.improved) == ["false_positive_rate"]


def test_a_category_that_gets_worse_holds_the_model():
    active = report(DDoS=0.99, Bot=0.80)
    candidate = report(recall=0.995, DDoS=0.99, Bot=0.70)

    result = DeployGate().decide(active, candidate)

    assert result.outcome is GateOutcome.HELD
    assert names(result.worsened) == ["recall: Bot"]


def test_a_category_that_gets_better_counts_as_an_improvement():
    result = DeployGate().decide(report(Bot=0.80), report(Bot=0.85))

    assert result.outcome is GateOutcome.AUTO_APPROVED
    assert names(result.improved) == ["recall: Bot"]


def test_a_category_missing_from_the_candidate_counts_as_worse():
    result = DeployGate().decide(report(Bot=0.80), report(precision=0.99))

    assert result.outcome is GateOutcome.HELD
    assert names(result.worsened) == ["recall: Bot"]


def test_a_category_only_the_candidate_has_is_ignored():
    # There is nothing to compare it with, so it can neither help nor hurt.
    result = DeployGate().decide(report(), report(Unknown=0.5))

    assert result.outcome is GateOutcome.NO_CHANGE


def test_tiny_floating_point_noise_is_not_a_change():
    result = DeployGate().decide(report(precision=0.97), report(precision=0.97 + 1e-12))

    assert result.outcome is GateOutcome.NO_CHANGE


def test_a_metric_that_could_not_be_calculated_is_worse_than_one_that_could():
    active = report()
    candidate = report(precision=None)

    result = DeployGate().decide(active, candidate)

    assert result.outcome is GateOutcome.HELD
    assert names(result.worsened) == ["precision"]


def test_a_metric_that_could_be_calculated_beats_one_that_could_not():
    result = DeployGate().decide(report(precision=None), report())

    assert result.outcome is GateOutcome.AUTO_APPROVED
    assert names(result.improved) == ["precision"]


def test_two_missing_values_are_no_change():
    result = DeployGate().decide(report(precision=None), report(precision=None))

    assert result.outcome is GateOutcome.NO_CHANGE


def test_accepts_metrics_results_from_the_evaluator():
    def result_with(false_positives):
        return MetricsResult(
            threshold=0.5,
            rows=110,
            true_positives=10,
            false_positives=false_positives,
            true_negatives=100 - false_positives,
            false_negatives=0,
            benign_alerts={},
            per_category={"DDoS": CategoryResult(support=10, caught=10, correct_category=10)},
        )

    result = DeployGate().decide(result_with(10), result_with(2))

    assert result.outcome is GateOutcome.AUTO_APPROVED
    assert names(result.improved) == ["precision", "false_positive_rate"]


def test_to_dict_is_ready_for_json_and_the_audit_log():
    result = DeployGate().decide(report(), report(precision=0.96))

    assert result.to_dict() == {
        "outcome": "Held",
        "improved": [],
        "worsened": [{"metric": "precision", "before": 0.97, "after": 0.96}],
    }


@pytest.mark.parametrize("outcome", list(GateOutcome))
def test_outcome_values_match_the_prd_wording(outcome):
    assert outcome.value in {"Auto-approved", "Held", "No change"}
