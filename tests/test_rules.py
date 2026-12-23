"""Tests for the threshold rules R1 to R7."""

import dataclasses
from pathlib import Path
from typing import Any

import pytest

from dnsexfil.capture import read_pcap
from dnsexfil.config import DEFAULT_CONFIG_PATH, load_config, parse_config
from dnsexfil.decoder import decode_stream
from dnsexfil.features import WindowAggregator
from dnsexfil.records import Config, DecodeStats, GroupStats, MachineStats, WindowResult
from dnsexfil.rules import evaluate_group, evaluate_machine
from lab.generate_pcaps import DGA_HOST, DURATION, START_TIME, TUNNEL_HOST, CaptureSummary
from tests.test_config import VALID

Generated = tuple[Path, dict[str, CaptureSummary]]

# The plan's starting values, written here so that calibrating config/rules.yaml in Phase 9
# never changes what these tests check.
STARTING: Config = parse_config(VALID, "starting values")

# A group and a machine on which no rule triggers, with plenty of samples.
QUIET_GROUP = GroupStats(machine="192.168.56.10", registered_domain="example.com",
                         queries=100, queries_per_minute=0.0, unique_subdomains=0,
                         txt_null_share=0.0, mean_entropy=0.0, mean_subdomain_length=0.0,
                         names=())
QUIET_MACHINE = MachineStats(machine="192.168.56.10", responses=100, nxdomain_responses=0,
                             nxdomain_rate=0.0, nxdomain_domains=0, nxdomain_names=())


def group(**changes: Any) -> GroupStats:
    return dataclasses.replace(QUIET_GROUP, **changes)


def machine(**changes: Any) -> MachineStats:
    return dataclasses.replace(QUIET_MACHINE, **changes)


def group_ids(stats: GroupStats, config: Config = STARTING) -> list[str]:
    return [result.rule_id for result in evaluate_group(stats, config)]


def machine_ids(stats: MachineStats, config: Config = STARTING) -> list[str]:
    return [result.rule_id for result in evaluate_machine(stats, config)]


def test_quiet_stats_trigger_nothing() -> None:
    assert group_ids(QUIET_GROUP) == []
    assert machine_ids(QUIET_MACHINE) == []


# --- Each limit: just below does not trigger, exactly at the limit triggers ---------------


@pytest.mark.parametrize("rule_id, field, below, limit", [
    ("R1", "mean_subdomain_length", 39.9, 40.0),
    ("R2", "mean_entropy", 3.79, 3.8),
    ("R3", "queries_per_minute", 99.0, 100.0),
    ("R4", "unique_subdomains", 49, 50),
    ("R5", "txt_null_share", 0.49, 0.5),
])
def test_group_rule_limit(rule_id: str, field: str, below: float, limit: float) -> None:
    assert group_ids(group(**{field: below})) == []
    assert group_ids(group(**{field: limit})) == [rule_id]


@pytest.mark.parametrize("rule_id, field, below, limit", [
    ("R6", "nxdomain_rate", 0.49, 0.5),
    ("R7", "nxdomain_domains", 19, 20),
])
def test_machine_rule_limit(rule_id: str, field: str, below: float, limit: float) -> None:
    assert machine_ids(machine(**{field: below})) == []
    assert machine_ids(machine(**{field: limit})) == [rule_id]


# --- Minimum number of samples ------------------------------------------------------------


def test_averages_and_shares_need_enough_queries() -> None:
    extreme = dict(mean_subdomain_length=200.0, mean_entropy=5.0, txt_null_share=1.0)
    assert group_ids(group(queries=19, **extreme)) == []
    assert group_ids(group(queries=20, **extreme)) == ["R1", "R2", "R5"]


def test_counts_do_not_need_a_minimum() -> None:
    # R3 and R4 count events: reaching their limit already means many samples.
    assert group_ids(group(queries=5, queries_per_minute=100.0, unique_subdomains=50)) == [
        "R3", "R4"]


def test_nxdomain_rate_needs_enough_responses() -> None:
    assert machine_ids(machine(responses=19, nxdomain_rate=1.0)) == []
    assert machine_ids(machine(responses=20, nxdomain_rate=1.0)) == ["R6"]


def test_one_txt_query_is_not_evidence() -> None:
    assert group_ids(group(queries=1, txt_null_share=1.0)) == []


# --- Configuration ------------------------------------------------------------------------


def test_disabled_rule_never_triggers() -> None:
    data = {**VALID, "rules": {**VALID["rules"],
                               "R4": {"enabled": False, "threshold": 50, "weight": 20}}}
    config = parse_config(data, "test")
    assert group_ids(group(unique_subdomains=500), config) == []


def test_changed_threshold_is_used() -> None:
    data = {**VALID, "rules": {**VALID["rules"],
                               "R4": {"enabled": True, "threshold": 100000, "weight": 20}}}
    config = parse_config(data, "test")
    assert group_ids(group(unique_subdomains=500), config) == []


# --- What a result contains ---------------------------------------------------------------


def test_result_contains_id_value_limit_weight_and_reason() -> None:
    [result] = evaluate_group(group(unique_subdomains=412), STARTING)
    assert (result.rule_id, result.measured, result.limit, result.weight) == (
        "R4", 412, 50.0, 20)
    assert result.reason == "412 unique subdomains in 60 s (limit 50)"


@pytest.mark.parametrize("stats, expected", [
    (group(mean_subdomain_length=83.53), "mean subdomain length 83.5 characters (limit 40)"),
    (group(mean_entropy=4.671), "mean entropy 4.67 bits per character (limit 3.8)"),
    (group(queries_per_minute=175.0), "175 queries per minute (limit 100)"),
    (group(txt_null_share=1.0), "100% of queries are TXT or NULL (limit 50%)"),
])
def test_group_reasons_give_the_value_and_the_limit(stats: GroupStats, expected: str) -> None:
    [result] = evaluate_group(stats, STARTING)
    assert result.reason == expected


@pytest.mark.parametrize("stats, expected", [
    (machine(nxdomain_rate=0.94, responses=94), "94% of 94 responses are NXDOMAIN (limit 50%)"),
    (machine(nxdomain_domains=88), "88 distinct domains answered NXDOMAIN in 60 s (limit 20)"),
])
def test_machine_reasons_give_the_value_and_the_limit(stats: MachineStats,
                                                      expected: str) -> None:
    [result] = evaluate_machine(stats, STARTING)
    assert result.reason == expected


# --- Generated captures -------------------------------------------------------------------


def windows_of_file(path: Path, config: Config) -> list[WindowResult]:
    aggregator = WindowAggregator(config.window_seconds)
    windows = []
    for event in decode_stream(read_pcap(path), DecodeStats()):
        windows += aggregator.add(event)
    return windows + aggregator.flush()


def full_windows(windows: list[WindowResult]) -> list[WindowResult]:
    return [w for w in windows if START_TIME <= w.start < START_TIME + DURATION]


def test_normal_capture_triggers_nothing_with_the_delivered_rules(generated: Generated) -> None:
    folder, _ = generated
    config = load_config(DEFAULT_CONFIG_PATH)
    for window in windows_of_file(folder / "normal.pcap", config):
        assert all(evaluate_group(g, config) == [] for g in window.groups)
        assert all(evaluate_machine(m, config) == [] for m in window.machines)


def test_tunnel_capture_triggers_the_group_rules(generated: Generated) -> None:
    folder, _ = generated
    windows = full_windows(windows_of_file(folder / "tunnel.pcap", STARTING))
    assert len(windows) == 3
    for window in windows:
        [tunnel] = [g for g in window.groups if g.machine == TUNNEL_HOST]
        assert tunnel.registered_domain == "tunnel.test"
        assert group_ids(tunnel) == ["R1", "R2", "R3", "R4", "R5"]


def test_dga_capture_triggers_the_machine_rules(generated: Generated) -> None:
    folder, _ = generated
    windows = full_windows(windows_of_file(folder / "dga.pcap", STARTING))
    assert len(windows) == 3
    for window in windows:
        assert all(group_ids(g) == [] for g in window.groups)  # invisible per group
        [dga] = [m for m in window.machines if m.machine == DGA_HOST]
        assert machine_ids(dga) == ["R6", "R7"]
