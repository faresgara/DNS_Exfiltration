"""Tests for the command-line interface."""

import subprocess
import sys
from pathlib import Path

import pytest

from dnsexfil.cli import EXIT_NOT_IMPLEMENTED, main
from lab.generate_pcaps import CaptureSummary

SUB_COMMANDS = ["live", "pcap", "train"]

Generated = tuple[Path, dict[str, CaptureSummary]]


def test_program_help_lists_every_sub_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])
    assert exit_info.value.code == 0
    output = capsys.readouterr().out
    for command in SUB_COMMANDS:
        assert command in output


@pytest.mark.parametrize("command", SUB_COMMANDS)
def test_sub_command_help_works(command: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([command, "--help"])
    assert exit_info.value.code == 0
    assert f"dnsexfil {command}" in capsys.readouterr().out


def test_unknown_sub_command_fails() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["unknown"])
    assert exit_info.value.code != 0


def test_missing_sub_command_fails() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([])
    assert exit_info.value.code != 0


@pytest.mark.parametrize(
    "argv",
    [
        ["live", "--interface", "eth0"],
        ["train", "--data", "train.csv", "--output", "model.joblib"],
    ],
)
def test_sub_commands_are_not_implemented_yet(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(argv) == EXIT_NOT_IMPLEMENTED
    assert "not implemented yet" in capsys.readouterr().err


def test_pcap_prints_the_totals(generated: Generated,
                                capsys: pytest.CaptureFixture[str]) -> None:
    folder, summaries = generated
    summary = summaries["mixed.pcap"]
    assert main(["pcap", str(folder / "mixed.pcap")]) == 0
    output = capsys.readouterr().out
    assert f"Packets read:   {summary.packets}" in output
    assert f"DNS queries:    {len(summary.queries)}" in output
    assert f"DNS responses:  {len(summary.responses)}" in output
    assert "Skipped:        0" in output


def test_pcap_verbose_prints_the_window_tables(
        generated: Generated, capsys: pytest.CaptureFixture[str]) -> None:
    folder, _ = generated
    assert main(["pcap", str(folder / "mixed.pcap"), "--verbose"]) == 0
    output = capsys.readouterr().out
    assert "=== Window 2026-01-15 10:00:00 to 10:01:00 UTC ===" in output
    assert "tunnel.test" in output
    assert "more groups" in output  # the DGA machine's many one-query groups are summed up
    assert "Windows:" in output


def test_pcap_verbose_prints_the_triggered_rules(
        generated: Generated, capsys: pytest.CaptureFixture[str]) -> None:
    folder, _ = generated
    assert main(["pcap", str(folder / "tunnel.pcap"), "--verbose"]) == 0
    output = capsys.readouterr().out
    assert "Triggered rules:" in output
    assert "R1 R2 R3 R4 R5  (weights 60)" in output
    assert "unique subdomains in 60 s (limit 50)" in output


def test_pcap_writes_alerts_and_report(generated: Generated, tmp_path: Path,
                                       capsys: pytest.CaptureFixture[str],
                                       caplog: pytest.LogCaptureFixture) -> None:
    folder, _ = generated
    alerts, report = tmp_path / "out" / "alerts.jsonl", tmp_path / "out" / "report.csv"
    assert main(["pcap", str(folder / "mixed.pcap"), "--alerts", str(alerts),
                 "--report", str(report)]) == 0
    assert len(alerts.read_text(encoding="utf-8").splitlines()) == 3
    assert report.read_text(encoding="utf-8").startswith("host,max_score,level")
    output = capsys.readouterr().out
    assert "Ranking (highest score first):" in output
    assert "Alerts written: 3" in output
    assert "rules-only mode, scores cannot exceed 60" in caplog.text


def test_pcap_verbose_shows_the_score(generated: Generated,
                                      capsys: pytest.CaptureFixture[str]) -> None:
    folder, _ = generated
    assert main(["pcap", str(folder / "tunnel.pcap"), "--verbose"]) == 0
    assert "(weights 60) -> score 60, suspect" in capsys.readouterr().out


def test_pcap_with_a_folder_as_alerts_path_is_one_clear_message(
        generated: Generated, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder, _ = generated
    assert main(["pcap", str(folder / "mixed.pcap"), "--alerts", str(tmp_path)]) == 1
    error = capsys.readouterr().err
    assert "Output path is a folder" in error
    assert "Traceback" not in error


def test_pcap_with_invalid_config_is_one_clear_message(
        generated: Generated, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder, _ = generated
    config = tmp_path / "rules.yaml"
    text = Path("config/rules.yaml").read_text(encoding="utf-8")
    config.write_text(text.replace("threshold: 50", "threshold: abc"), encoding="utf-8")
    assert main(["pcap", str(folder / "tunnel.pcap"), "--config", str(config)]) == 1
    error = capsys.readouterr().err
    assert "rules.R4.threshold must be a number, got 'abc'" in error
    assert "Traceback" not in error
    assert len(error.strip().splitlines()) == 1


def test_pcap_without_verbose_prints_no_window(generated: Generated,
                                               capsys: pytest.CaptureFixture[str]) -> None:
    folder, _ = generated
    assert main(["pcap", str(folder / "mixed.pcap")]) == 0
    assert "=== Window" not in capsys.readouterr().out


def test_pcap_missing_file_is_one_clear_message(tmp_path: Path,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["pcap", str(tmp_path / "missing.pcap")]) == 1
    error = capsys.readouterr().err
    assert "error: File not found" in error
    assert "Traceback" not in error


def test_python_dash_m_runs_the_program() -> None:
    # Runs the real command in a separate process, as a user would.
    result = subprocess.run(
        [sys.executable, "-m", "dnsexfil", "--help"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    assert result.returncode == 0
    assert "pcap" in result.stdout
