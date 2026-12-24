"""Tests for the risk score and its levels."""

import pytest

from dnsexfil.config import parse_config
from dnsexfil.records import ModelResult, RuleResult
from dnsexfil.scoring import (CRITICAL, NORMAL, SUSPECT, is_alert, level, make_verdict,
                              model_points, round_half_up, rule_points, total_score)
from tests.test_config import VALID

SETTINGS = parse_config(VALID, "test").score  # cap 60, model 40, 20 names, levels 40 / 70


def rule(weight: int, rule_id: str = "R1", reason: str = "a reason") -> RuleResult:
    return RuleResult(rule_id=rule_id, measured=0.0, limit=0.0, weight=weight, reason=reason)


def score_of(points_from_rules: int, distinct_names: int, malicious_share: float) -> int:
    return total_score(points_from_rules, model_points(malicious_share, distinct_names, SETTINGS))


@pytest.mark.parametrize("points, names, share, expected_score, expected_level", [
    (0, 30, 0.0, 0, NORMAL),
    (20, 10, 0.5, 30, NORMAL),  # 20 + 40 x 0.5 x (10 / 20) = 20 + 10
    (0, 20, 1.0, 40, SUSPECT),  # the model alone reaches "suspect", never more
    (30, 20, 1.0, 70, CRITICAL),  # rules and model agree
    (60, 30, 1.0, 100, CRITICAL),
])
def test_score_examples_from_the_plan(points: int, names: int, share: float,
                                      expected_score: int, expected_level: str) -> None:
    score = score_of(points, names, share)
    assert score == expected_score
    assert level(score, SETTINGS) == expected_level


def test_rule_weights_above_the_cap_are_capped() -> None:
    assert rule_points([rule(20), rule(20), rule(20), rule(20)], cap=60) == 60
    assert rule_points([rule(10), rule(20)], cap=60) == 30
    assert rule_points([], cap=60) == 0


def test_rules_alone_cannot_reach_critical() -> None:
    every_rule = [rule(10), rule(10), rule(10), rule(20), rule(10), rule(20), rule(10)]
    score = total_score(rule_points(every_rule, SETTINGS.rule_points_cap), 0.0)
    assert score == 60
    assert level(score, SETTINGS) == SUSPECT


@pytest.mark.parametrize("score, expected", [
    (0, NORMAL), (39, NORMAL), (40, SUSPECT), (69, SUSPECT), (70, CRITICAL), (100, CRITICAL),
])
def test_level_boundaries(score: int, expected: str) -> None:
    assert level(score, SETTINGS) == expected


def test_model_points_grow_with_the_number_of_names() -> None:
    assert model_points(1.0, 0, SETTINGS) == 0.0
    assert model_points(1.0, 5, SETTINGS) == 10.0  # a quarter of 40
    assert model_points(1.0, 20, SETTINGS) == 40.0
    assert model_points(1.0, 200, SETTINGS) == 40.0  # never more than the maximum


@pytest.mark.parametrize("value, expected", [(42.5, 43), (42.4, 42), (0.5, 1), (2.5, 3)])
def test_rounding_is_half_up(value: float, expected: int) -> None:
    assert round_half_up(value) == expected


def test_score_stays_between_0_and_100() -> None:
    assert total_score(90, 40.0) == 100
    assert total_score(0, 0.0) == 0


def test_verdict_collects_points_and_reasons() -> None:
    verdict = make_verdict(0.0, 60.0, "192.168.56.11", "tunnel.test",
                           [rule(20, "R4", "reason R4"), rule(10, "R5", "reason R5")],
                           ModelResult(0.0, 100, None), SETTINGS)
    assert (verdict.rule_points, verdict.model_points, verdict.score) == (30, 0.0, 30)
    assert verdict.level == NORMAL
    assert verdict.reasons == ("reason R4", "reason R5")
    assert verdict.parent_domain == "tunnel.test"


def test_machine_level_verdict_has_no_parent_domain() -> None:
    verdict = make_verdict(0.0, 60.0, "192.168.56.12", None, [rule(20), rule(10)],
                           ModelResult(1.0, 20, "model"), SETTINGS)
    assert verdict.parent_domain is None
    assert (verdict.score, verdict.level) == (70, CRITICAL)
    assert verdict.reasons == ("a reason", "a reason", "model")  # the classifier comes last


@pytest.mark.parametrize("points, expected", [(39, False), (40, True), (70, True)])
def test_alerts_start_at_suspect(points: int, expected: bool) -> None:
    verdict = make_verdict(0.0, 60.0, "10.0.0.1", "x.test", [rule(points)], None, SETTINGS)
    assert is_alert(verdict) is expected
