"""Threshold rules (BF5): compare the window indicators with the limits of config/rules.yaml.

The code fixes WHAT each rule measures; the configuration file fixes its limit, its weight and
whether it is enabled. A rule triggers when the measured value is greater than or EQUAL to
its limit.
"""

from collections.abc import Callable
from dataclasses import dataclass

from dnsexfil.records import Config, GroupStats, MachineStats, RuleResult

Stats = GroupStats | MachineStats


@dataclass(frozen=True)
class RuleDefinition:
    """What a rule measures and how it explains itself."""

    rule_id: str
    is_share: bool  # the limit is a share between 0 and 1
    # Averages and shares are meaningless on a few samples: one odd query is not evidence.
    needs_min_samples: bool
    measure: Callable[[Stats], float]
    samples: Callable[[Stats], int]
    describe: Callable[[float, float, Stats, float], str]  # measured, limit, stats, window


def _number(value: float) -> str:
    """A number with at most one decimal: 175.0 -> "175", 83.53 -> "83.5"."""
    return f"{value:.1f}".rstrip("0").rstrip(".")


def _r1(measured: float, limit: float, stats: Stats, window: float) -> str:
    return f"mean subdomain length {_number(measured)} characters (limit {_number(limit)})"


def _r2(measured: float, limit: float, stats: Stats, window: float) -> str:
    return f"mean entropy {measured:.2f} bits per character (limit {limit:g})"


def _r3(measured: float, limit: float, stats: Stats, window: float) -> str:
    return f"{_number(measured)} queries per minute (limit {_number(limit)})"


def _r4(measured: float, limit: float, stats: Stats, window: float) -> str:
    return f"{measured:.0f} unique subdomains in {window:g} s (limit {limit:g})"


def _r5(measured: float, limit: float, stats: Stats, window: float) -> str:
    return f"{measured:.0%} of queries are TXT or NULL (limit {limit:.0%})"


def _r6(measured: float, limit: float, stats: Stats, window: float) -> str:
    return (f"{measured:.0%} of {stats.responses} responses are NXDOMAIN "
            f"(limit {limit:.0%})")


def _r7(measured: float, limit: float, stats: Stats, window: float) -> str:
    return f"{measured:.0f} distinct domains answered NXDOMAIN in {window:g} s (limit {limit:g})"


def _queries(stats: Stats) -> int:
    return stats.queries


def _responses(stats: Stats) -> int:
    return stats.responses


# Group level, (machine, registered domain): rules that reveal a tunnel.
GROUP_RULES = (
    RuleDefinition(rule_id="R1", is_share=False, needs_min_samples=True,
                   measure=lambda s: s.mean_subdomain_length, samples=_queries, describe=_r1),
    RuleDefinition(rule_id="R2", is_share=False, needs_min_samples=True,
                   measure=lambda s: s.mean_entropy, samples=_queries, describe=_r2),
    RuleDefinition(rule_id="R3", is_share=False, needs_min_samples=False,
                   measure=lambda s: s.queries_per_minute, samples=_queries, describe=_r3),
    RuleDefinition(rule_id="R4", is_share=False, needs_min_samples=False,
                   measure=lambda s: s.unique_subdomains, samples=_queries, describe=_r4),
    RuleDefinition(rule_id="R5", is_share=True, needs_min_samples=True,
                   measure=lambda s: s.txt_null_share, samples=_queries, describe=_r5),
)

# Machine level, all domains together: rules that reveal a DGA.
MACHINE_RULES = (
    RuleDefinition(rule_id="R6", is_share=True, needs_min_samples=True,
                   measure=lambda s: s.nxdomain_rate, samples=_responses, describe=_r6),
    RuleDefinition(rule_id="R7", is_share=False, needs_min_samples=False,
                   measure=lambda s: s.nxdomain_domains, samples=_responses, describe=_r7),
)

ALL_RULES = {rule.rule_id: rule for rule in GROUP_RULES + MACHINE_RULES}


def apply_rule(rule: RuleDefinition, stats: Stats, config: Config) -> RuleResult | None:
    """Return the rule's result if it triggers on ``stats``, else None."""
    settings = config.rules[rule.rule_id]
    if not settings.enabled:
        return None
    if rule.needs_min_samples and rule.samples(stats) < config.min_samples:
        return None
    measured = rule.measure(stats)
    if measured < settings.threshold:
        return None
    return RuleResult(
        rule_id=rule.rule_id,
        measured=measured,
        limit=settings.threshold,
        weight=settings.weight,
        reason=rule.describe(measured, settings.threshold, stats, config.window_seconds),
    )


def evaluate_group(stats: GroupStats, config: Config) -> list[RuleResult]:
    """The group-level rules (R1-R5) that trigger on one (machine, domain) group."""
    results = [apply_rule(rule, stats, config) for rule in GROUP_RULES]
    return [result for result in results if result is not None]


def evaluate_machine(stats: MachineStats, config: Config) -> list[RuleResult]:
    """The machine-level rules (R6-R7) that trigger on one machine."""
    results = [apply_rule(rule, stats, config) for rule in MACHINE_RULES]
    return [result for result in results if result is not None]
