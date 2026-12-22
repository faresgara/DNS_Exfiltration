"""Tests for the command-line skeleton (Phase 0)."""

import subprocess
import sys

import pytest

from dnsexfil.cli import EXIT_NOT_IMPLEMENTED, main

SUB_COMMANDS = ["live", "pcap", "train"]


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
        ["pcap", "capture.pcap"],
        ["train", "--data", "train.csv", "--output", "model.joblib"],
    ],
)
def test_sub_commands_are_not_implemented_yet(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(argv) == EXIT_NOT_IMPLEMENTED
    assert "not implemented yet" in capsys.readouterr().err


def test_python_dash_m_runs_the_program() -> None:
    # Runs the real command in a separate process, as a user would.
    result = subprocess.run(
        [sys.executable, "-m", "dnsexfil", "--help"],
        capture_output=True, text=True, encoding="utf-8", check=False,
    )
    assert result.returncode == 0
    assert "pcap" in result.stdout
