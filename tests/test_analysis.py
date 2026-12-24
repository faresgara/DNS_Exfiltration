"""Tests for analysis.py and the text outputs shared by the command line and the interface."""

import tempfile
from pathlib import Path

import pytest

from dnsexfil import analysis
from dnsexfil.alerts import AlertWriter, alerts_jsonl_text
from dnsexfil.analysis import analyse_capture_bytes, analyse_packets, machine_scores
from dnsexfil.capture import CaptureError, read_pcap
from dnsexfil.config import (DEFAULT_CONFIG_PATH, MAX_CONFIG_BYTES, ConfigError,
                             config_from_bytes, load_config)
from dnsexfil.records import Config, ModelResult
from dnsexfil.report import report_csv_text, write_report
from dnsexfil.scoring import make_verdict
from lab.generate_pcaps import DGA_HOST, NORMAL_HOST, TUNNEL_HOST, CaptureSummary
from tests.test_pipeline import STARTING, analyse

Generated = tuple[Path, dict[str, CaptureSummary]]


def mixed(generated: Generated) -> Path:
    folder, _ = generated
    return folder / "mixed.pcap"


# --- analyse_packets ------------------------------------------------------------------------


def test_same_ranking_as_the_pipeline(generated: Generated, tmp_path: Path) -> None:
    expected = analyse(mixed(generated), STARTING, tmp_path / "alerts.jsonl")
    result = analyse_packets(read_pcap(mixed(generated)), STARTING)
    assert result.rows == expected


def test_mixed_capture_results(generated: Generated) -> None:
    _, summaries = generated
    result = analyse_packets(read_pcap(mixed(generated)), STARTING)
    summary = summaries["mixed.pcap"]
    assert result.stats.packets == summary.packets
    assert result.stats.queries == len(summary.queries)
    assert result.stats.responses == len(summary.responses)
    assert [row.host for row in result.rows] == [TUNNEL_HOST, DGA_HOST, NORMAL_HOST]
    assert len(result.alerts) == 3
    assert {alert.machine for alert in result.alerts} == {TUNNEL_HOST}
    assert result.late_events == 0


def test_alerts_kept_in_memory_equal_the_alert_file(generated: Generated,
                                                    tmp_path: Path) -> None:
    path = tmp_path / "alerts.jsonl"
    with AlertWriter(path) as writer:
        result = analyse_packets(read_pcap(mixed(generated)), STARTING, writer)
    assert writer.count == len(result.alerts) == 3
    # The interface offers this text as a download: it must be the file the CLI writes.
    assert alerts_jsonl_text(result.alerts).encode("utf-8") == path.read_bytes()


def test_report_text_equals_the_report_file(generated: Generated, tmp_path: Path) -> None:
    result = analyse_packets(read_pcap(mixed(generated)), STARTING)
    path = tmp_path / "report.csv"
    write_report(path, result.rows)
    assert report_csv_text(result.rows).encode("utf-8") == path.read_bytes()


def test_timeline_has_one_point_per_machine_and_window(generated: Generated) -> None:
    result = analyse_packets(read_pcap(mixed(generated)), STARTING)
    keys = [(point.window_end, point.host) for point in result.timeline]
    assert len(keys) == len(set(keys))
    assert len({point.window_end for point in result.timeline}) == result.windows
    # The highest point of each machine is its score in the ranking.
    for row in result.rows:
        assert max(point.score for point in result.timeline if point.host == row.host) \
            == row.max_score


def test_window_callback_is_still_called(generated: Generated) -> None:
    seen = []
    result = analyse_packets(read_pcap(mixed(generated)), STARTING,
                             on_window=lambda window, verdicts: seen.append(window.end))
    assert len(seen) == result.windows


def test_machine_scores_keeps_the_highest_score() -> None:
    score = STARTING.score
    verdicts = [
        make_verdict(0, 60, "10.0.0.1", "a.test", [], None, score),  # 0
        make_verdict(0, 60, "10.0.0.1", None, [], ModelResult(1.0, 20, "x"), score),  # 40
        make_verdict(0, 60, "10.0.0.2", "b.test", [], ModelResult(0.5, 20, "x"), score),  # 20
    ]
    assert machine_scores(verdicts) == {"10.0.0.1": 40, "10.0.0.2": 20}
    assert machine_scores([]) == {}


# --- analyse_capture_bytes (uploads) --------------------------------------------------------


@pytest.fixture
def private_temp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Make tempfile use a folder of this test, to check that nothing is left behind."""
    folder = tmp_path / "temp"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    return folder


def test_upload_gives_the_same_result_as_the_file(generated: Generated,
                                                  private_temp: Path) -> None:
    content = mixed(generated).read_bytes()
    from_bytes = analyse_capture_bytes(content, STARTING, "mixed.pcap")
    from_file = analyse_packets(read_pcap(mixed(generated)), STARTING)
    assert from_bytes.rows == from_file.rows
    assert from_bytes.alerts == from_file.alerts
    assert list(private_temp.iterdir()) == []  # temporary file deleted


def test_upload_that_is_not_a_capture(private_temp: Path) -> None:
    with pytest.raises(CaptureError) as caught:
        analyse_capture_bytes(b"just some text, not a capture", STARTING, "notes.pcap")
    # The message names the user's file, not the temporary path.
    assert str(caught.value) == "Not a valid PCAP or PCAPNG file: notes.pcap"
    assert list(private_temp.iterdir()) == []


def test_empty_upload() -> None:
    with pytest.raises(CaptureError, match="The file is empty: empty.pcap"):
        analyse_capture_bytes(b"", STARTING, "empty.pcap")


def test_upload_too_large(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(analysis, "MAX_CAPTURE_BYTES", 10)
    with pytest.raises(CaptureError, match="too large: big.pcap"):
        analyse_capture_bytes(b"x" * 11, STARTING, "big.pcap")


# --- Rules received as bytes ----------------------------------------------------------------


def default_rules() -> Config:
    return load_config(DEFAULT_CONFIG_PATH)


def test_rules_from_bytes_equal_rules_from_the_file() -> None:
    content = DEFAULT_CONFIG_PATH.read_bytes()
    assert config_from_bytes(content, "rules.yaml") == default_rules()


def test_rules_from_bytes_name_the_source_in_errors() -> None:
    with pytest.raises(ConfigError, match="^my_rules.yaml: invalid YAML at line"):
        config_from_bytes(b"window_seconds: 60\nrules: [\n", "my_rules.yaml")


def test_rules_that_are_not_text() -> None:
    with pytest.raises(ConfigError, match="cannot be read as UTF-8"):
        config_from_bytes(b"\xff\xfe\x00\x81", "rules.yaml")


def test_rules_file_too_large() -> None:
    with pytest.raises(ConfigError, match="too large"):
        config_from_bytes(b"#" * (MAX_CONFIG_BYTES + 1), "rules.yaml")
