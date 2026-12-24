"""Risk score from 0 to 100 and its level (BF7).

    score = rule_points + model_points, rounded, between 0 and 100
    rule_points  = sum of the weights of the triggered rules, capped (60)
    model_points = model_max (40) x malicious_share x min(1, distinct_names / names_for_full)

With the default settings neither part can reach "critical" (70) alone: the rules and the
model must agree, like a vault that needs two keys.
"""

import math
from collections.abc import Sequence

from dnsexfil.records import ModelResult, RuleResult, ScoreConfig, Verdict

NORMAL = "normal"
SUSPECT = "suspect"
CRITICAL = "critical"
MAX_SCORE = 100


def rule_points(results: Sequence[RuleResult], cap: int) -> int:
    """Sum of the weights of the triggered rules, capped."""
    return min(sum(result.weight for result in results), cap)


def model_points(malicious_share: float, distinct_names: int, settings: ScoreConfig) -> float:
    """Points given by the classifier.

    ``malicious_share`` says how bad the names are; the second factor says how sure we are:
    with 5 names the model gives a quarter of its points, with 20 or more all of them.
    """
    confidence = min(1.0, distinct_names / settings.names_for_full_model_points)
    return settings.model_points_max * malicious_share * confidence


def round_half_up(value: float) -> int:
    """Round 42.5 to 43. Python's round() gives 42 ("banker's rounding"), which surprises."""
    return math.floor(value + 0.5)


def total_score(points_from_rules: float, points_from_model: float) -> int:
    """The rounded score, kept between 0 and 100."""
    return max(0, min(MAX_SCORE, round_half_up(points_from_rules + points_from_model)))


def level(score: int, settings: ScoreConfig) -> str:
    """normal below the suspect limit, critical from the critical limit, suspect between."""
    if score >= settings.critical:
        return CRITICAL
    if score >= settings.suspect:
        return SUSPECT
    return NORMAL


def is_alert(verdict: Verdict) -> bool:
    """An alert is raised from level "suspect": one place decides it for every output."""
    return verdict.level != NORMAL


def make_verdict(window_start: float, window_end: float, machine: str,
                 parent_domain: str | None, results: Sequence[RuleResult],
                 model: ModelResult | None, settings: ScoreConfig) -> Verdict:
    """Score one candidate (a group, or a machine when ``parent_domain`` is None).

    ``model`` is None in rules-only mode: the classifier then gives no point.
    """
    points_from_rules = rule_points(results, settings.rule_points_cap)
    points_from_model = 0.0
    reasons = [result.reason for result in results]
    if model is not None:
        points_from_model = model_points(model.malicious_share, model.distinct_names, settings)
        if model.reason is not None:
            reasons.append(model.reason)
    score = total_score(points_from_rules, points_from_model)
    return Verdict(
        window_start=window_start,
        window_end=window_end,
        machine=machine,
        parent_domain=parent_domain,
        rules=tuple(results),
        rule_points=points_from_rules,
        model_points=points_from_model,
        score=score,
        level=level(score, settings),
        reasons=tuple(reasons),
    )
