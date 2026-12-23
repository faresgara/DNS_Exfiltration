"""Tests for JSON Lines alerts."""

import json
from pathlib import Path

import pytest

from dnsexfil.alerts import (AlertWriter, OutputError, alert_record, format_alert, iso_time,
                             open_output)
from dnsexfil.records import Verdict

REQUIRED_FIELDS = {"timestamp", "host", "parent_domain", "score", "level", "reasons"}
WINDOW_START = 1768471200.0  # 2026-01-15 10:00:00 UTC


def verdict(parent_domain: str | None = "tunnel.test", score: int = 60,
            reasons: tuple[str, ...] = ("174 unique subdomains in 60 s (limit 50)",)) -> Verdict:
    return Verdict(window_start=WINDOW_START, window_end=WINDOW_START + 60,
                   machine="192.168.56.11", parent_domain=parent_domain, rules=(),
                   rule_points=score, model_points=0.0, score=score, level="suspect",
                   reasons=reasons)


def test_alert_has_every_required_field() -> None:
    record = json.loads(format_alert(verdict()))
    assert set(record) == REQUIRED_FIELDS
    assert record["host"] == "192.168.56.11"
    assert record["parent_domain"] == "tunnel.test"
    assert (record["score"], record["level"]) == (60, "suspect")
    assert record["reasons"] == ["174 unique subdomains in 60 s (limit 50)"]


def test_timestamp_is_the_end_of_the_window_in_iso_format() -> None:
    assert alert_record(verdict())["timestamp"] == "2026-01-15T10:01:00+00:00"
    assert iso_time(0.0) == "1970-01-01T00:00:00+00:00"


def test_machine_level_alert_has_null_parent_domain() -> None:
    line = format_alert(verdict(parent_domain=None))
    assert '"parent_domain": null' in line
    assert json.loads(line)["parent_domain"] is None


def test_alert_is_one_line() -> None:
    assert "\n" not in format_alert(verdict(reasons=("first", "second")))


def test_writer_writes_one_valid_json_object_per_line(tmp_path: Path) -> None:
    path = tmp_path / "alerts.jsonl"
    with AlertWriter(path) as writer:
        writer.write(verdict())
        writer.write(verdict(parent_domain=None, score=70))
    assert writer.count == 2
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    for line in lines:
        record = json.loads(line)
        assert set(record) == REQUIRED_FIELDS
        assert len(record["reasons"]) >= 1


def test_non_ascii_text_survives(tmp_path: Path) -> None:
    path = tmp_path / "alerts.jsonl"
    with AlertWriter(path) as writer:
        writer.write(verdict(reasons=("name ab\u00bd12.tunnel.test",)))
    assert json.loads(path.read_text(encoding="utf-8"))["reasons"] == [
        "name ab\u00bd12.tunnel.test"]


def test_missing_output_folder_is_created(tmp_path: Path) -> None:
    path = tmp_path / "new" / "folder" / "alerts.jsonl"
    with AlertWriter(path) as writer:
        writer.write(verdict())
    assert path.is_file()


def test_existing_file_is_replaced(tmp_path: Path) -> None:
    path = tmp_path / "alerts.jsonl"
    path.write_text("old line\n", encoding="utf-8")
    with AlertWriter(path):
        pass
    assert path.read_text(encoding="utf-8") == ""


def test_folder_as_output_path_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(OutputError, match="is a folder"):
        open_output(tmp_path)
