"""Tests for the whole analysis chain: windows, rules, score, alerts and report."""

import csv
import json
from pathlib import Path

from dnsexfil.alerts import AlertWriter
from dnsexfil.capture import read_pcap
from dnsexfil.config import DEFAULT_CONFIG_PATH, load_config, parse_config
from dnsexfil.decoder import decode_stream
from dnsexfil.pipeline import Pipeline, judge_window
from dnsexfil.records import (Config, DecodeStats, GroupStats, MachineStats, Verdict,
                              WindowResult)
from dnsexfil.report import COLUMNS, Ranking, report_row, write_report
from lab.generate_pcaps import DGA_HOST, NORMAL_HOST, TUNNEL_HOST, CaptureSummary
from tests.test_config import VALID

Generated = tuple[Path, dict[str, CaptureSummary]]
STARTING: Config = parse_config(VALID, "starting values")


def analyse(path: Path, config: Config, alerts: Path) -> list:
    """Run the pipeline on a capture, writing alerts; return the ranking."""
    with AlertWriter(alerts) as writer:
        pipeline = Pipeline(config, writer)
        for event in decode_stream(read_pcap(path), DecodeStats()):
            pipeline.process(event)
        return pipeline.finish()


def read_alerts(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


# --- On the mixed capture, rules-only mode ------------------------------------------------


def test_mixed_capture_ranks_the_tunnel_first(generated: Generated, tmp_path: Path) -> None:
    folder, _ = generated
    rows = analyse(folder / "mixed.pcap", STARTING, tmp_path / "alerts.jsonl")
    assert [row.host for row in rows] == [TUNNEL_HOST, DGA_HOST, NORMAL_HOST]
    tunnel, dga, normal = rows
    assert (tunnel.max_score, tunnel.level) == (60, "suspect")
    assert tunnel.parent_domain == "tunnel.test"
    assert tunnel.alerts == 3  # one per full window
    # Rules alone give the DGA 30 points (R6 + R7): below "suspect" with these starting weights.
    assert (dga.max_score, dga.level, dga.parent_domain) == (30, "normal", None)
    assert (normal.max_score, normal.alerts) == (0, 0)


def test_mixed_capture_alerts_are_valid(generated: Generated, tmp_path: Path) -> None:
    folder, _ = generated
    alerts_path = tmp_path / "alerts.jsonl"
    analyse(folder / "mixed.pcap", STARTING, alerts_path)
    alerts = read_alerts(alerts_path)
    assert len(alerts) == 3
    for alert in alerts:
        assert set(alert) == {"timestamp", "host", "parent_domain", "score", "level", "reasons"}
        assert alert["host"] == TUNNEL_HOST  # the normal machine has no alert
        assert alert["parent_domain"] == "tunnel.test"
        assert alert["level"] in ("suspect", "critical")
        assert 40 <= alert["score"] <= 60  # rules-only mode cannot go higher
        assert len(alert["reasons"]) >= 1
    assert alerts[0]["timestamp"] == "2026-01-15T10:01:00+00:00"


def test_normal_capture_raises_no_alert_with_the_delivered_rules(
        generated: Generated, tmp_path: Path) -> None:
    folder, _ = generated
    alerts_path = tmp_path / "alerts.jsonl"
    rows = analyse(folder / "normal.pcap", load_config(DEFAULT_CONFIG_PATH), alerts_path)
    assert alerts_path.read_text(encoding="utf-8") == ""
    assert [row.level for row in rows] == ["normal"]


def test_report_has_one_line_per_machine_sorted_by_score(
        generated: Generated, tmp_path: Path) -> None:
    folder, _ = generated
    rows = analyse(folder / "mixed.pcap", STARTING, tmp_path / "alerts.jsonl")
    report = tmp_path / "out" / "report.csv"
    write_report(report, rows)
    with report.open(encoding="utf-8", newline="") as file:
        lines = list(csv.DictReader(file))
    assert list(lines[0]) == COLUMNS
    assert [line["host"] for line in lines] == [TUNNEL_HOST, DGA_HOST, NORMAL_HOST]
    scores = [int(line["max_score"]) for line in lines]
    assert scores == sorted(scores, reverse=True)
    assert lines[0]["first_alert"] == "2026-01-15T10:01:00+00:00"
    assert lines[2]["first_alert"] == ""  # the normal machine never raised an alert


# --- Hand-written windows -----------------------------------------------------------------


def window_with(groups: tuple[GroupStats, ...] = (),
                machines: tuple[MachineStats, ...] = ()) -> WindowResult:
    return WindowResult(start=0.0, end=60.0, groups=groups, machines=machines)


def test_machine_level_verdict_has_no_parent_domain() -> None:
    dga = MachineStats(machine="10.0.0.5", responses=100, nxdomain_responses=90,
                       nxdomain_rate=0.9, nxdomain_domains=80, nxdomain_names=())
    [verdict] = judge_window(window_with(machines=(dga,)), STARTING)
    assert verdict.parent_domain is None
    assert [r.rule_id for r in verdict.rules] == ["R6", "R7"]
    assert verdict.score == 30


def verdict_for(machine: str, score: int, level: str = "normal") -> Verdict:
    return Verdict(window_start=0.0, window_end=60.0, machine=machine, parent_domain=None,
                   rules=(), rule_points=score, model_points=0.0, score=score, level=level,
                   reasons=())


def test_equal_scores_are_sorted_by_ip_address() -> None:
    ranking = Ranking()
    machines = tuple(MachineStats(machine=ip, responses=0, nxdomain_responses=0,
                                  nxdomain_rate=0.0, nxdomain_domains=0, nxdomain_names=())
                     for ip in ("10.0.0.10", "10.0.0.9", "fd00::1", "10.0.0.2"))
    ranking.add_window(window_with(machines=machines),
                       [verdict_for("10.0.0.10", 50, "suspect")])
    # 10.0.0.9 comes before 10.0.0.10 as an address, not as text; IPv4 before IPv6.
    assert [row.host for row in ranking.rows()] == ["10.0.0.10", "10.0.0.2", "10.0.0.9",
                                                    "fd00::1"]


def test_report_row_of_a_quiet_machine() -> None:
    ranking = Ranking()
    quiet = MachineStats(machine="10.0.0.1", responses=3, nxdomain_responses=0,
                         nxdomain_rate=0.0, nxdomain_domains=0, nxdomain_names=())
    ranking.add_window(window_with(machines=(quiet,)), [verdict_for("10.0.0.1", 0)])
    assert report_row(ranking.rows()[0]) == {
        "host": "10.0.0.1", "max_score": 0, "level": "normal", "parent_domain": "",
        "alerts": 0, "windows": 1, "first_alert": "", "last_alert": ""}
