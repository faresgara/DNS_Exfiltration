"""Tests for loading and validating config/rules.yaml."""

import copy
from pathlib import Path
from typing import Any

import pytest

from dnsexfil.config import DEFAULT_CONFIG_PATH, ConfigError, load_config, parse_config

VALID: dict[str, Any] = {
    "window_seconds": 60,
    "min_samples": 20,
    "rules": {
        "R1": {"enabled": True, "threshold": 40, "weight": 10},
        "R2": {"enabled": True, "threshold": 3.8, "weight": 10},
        "R3": {"enabled": True, "threshold": 100, "weight": 10},
        "R4": {"enabled": True, "threshold": 50, "weight": 20},
        "R5": {"enabled": True, "threshold": 0.5, "weight": 10},
        "R6": {"enabled": True, "threshold": 0.5, "weight": 20},
        "R7": {"enabled": True, "threshold": 20, "weight": 10},
    },
    "score": {
        "rule_points_cap": 60,
        "model_points_max": 40,
        "malicious_probability": 0.80,
        "names_for_full_model_points": 20,
        "levels": {"suspect": 40, "critical": 70},
    },
}


def changed(path: str, value: Any = None, delete: bool = False) -> dict[str, Any]:
    """A copy of VALID with one key changed or deleted. ``path`` is like "rules.R4.weight"."""
    data = copy.deepcopy(VALID)
    *parents, last = path.split(".")
    target = data
    for key in parents:
        target = target[key]
    if delete:
        del target[last]
    else:
        target[last] = value
    return data


def test_valid_data_is_accepted() -> None:
    config = parse_config(VALID, "test")
    assert config.window_seconds == 60.0
    assert config.min_samples == 20
    assert config.rules["R4"].threshold == 50.0
    assert config.rules["R4"].weight == 20
    assert config.rules["R4"].enabled is True
    assert config.score.rule_points_cap == 60
    assert config.score.malicious_probability == 0.80
    assert (config.score.suspect, config.score.critical) == (40, 70)


def test_delivered_rules_file_is_valid() -> None:
    config = load_config(DEFAULT_CONFIG_PATH)
    assert sorted(config.rules) == ["R1", "R2", "R3", "R4", "R5", "R6", "R7"]


@pytest.mark.parametrize("data, message", [
    (changed("window_seconds", delete=True), "window_seconds is missing"),
    (changed("window_seconds", 0), "window_seconds must be positive"),
    (changed("window_seconds", -60), "window_seconds must not be negative"),
    (changed("window_seconds", "abc"), "window_seconds must be a number, got 'abc'"),
    (changed("min_samples", -1), "min_samples must not be negative"),
    (changed("min_samples", 2.5), "min_samples must be a whole number"),
    (changed("rules", delete=True), "rules is missing"),
    (changed("rules", [1, 2]), "rules must be a mapping"),
    (changed("rules.R4", delete=True), "rules.R4 is missing"),
    (changed("rules.R4.weight", delete=True), "rules.R4.weight is missing"),
    (changed("rules.R4.threshold", "abc"), "rules.R4.threshold must be a number, got 'abc'"),
    (changed("rules.R4.threshold", True), "rules.R4.threshold must be a number, got True"),
    (changed("rules.R4.threshold", float("inf")), "rules.R4.threshold must be a finite"),
    (changed("rules.R3.threshold", -5), "rules.R3.threshold must not be negative"),
    (changed("rules.R5.threshold", 50), "rules.R5.threshold is a share"),
    (changed("rules.R6.threshold", 1.5), "rules.R6.threshold is a share"),
    (changed("rules.R1.weight", 2.5), "rules.R1.weight must be a whole number"),
    (changed("rules.R1.weight", -10), "rules.R1.weight must not be negative"),
    (changed("rules.R1.enabled", "yes"), "rules.R1.enabled must be true or false"),
    (changed("rules.R8", {"enabled": True, "threshold": 1, "weight": 1}), "unknown rule 'R8'"),
    (changed("rules.R1.treshold", 40), "unknown key rules.R1.treshold"),
    (changed("windows_seconds", 60), "unknown key windows_seconds"),
    (changed("score", delete=True), "score is missing"),
    (changed("score.rule_points_cap", delete=True), "score.rule_points_cap is missing"),
    (changed("score.rule_points_cap", 120), "score.rule_points_cap must be at most 100"),
    (changed("score.model_points_max", 40.5), "score.model_points_max must be a whole number"),
    (changed("score.malicious_probability", 80), "score.malicious_probability is a probability"),
    (changed("score.names_for_full_model_points", 0), "names_for_full_model_points must be at"),
    (changed("score.levels.critical", delete=True), "score.levels.critical is missing"),
    (changed("score.levels.suspect", 70), "score.levels must satisfy 0 < suspect < critical"),
    (changed("score.levels.suspect", 0), "score.levels must satisfy"),
    (changed("score.levels.critical", 101), "score.levels must satisfy"),
    (changed("score.levels.warning", 50), "unknown key score.levels.warning"),
    ([1, 2, 3], "the file must be a mapping"),
    (None, "the file is empty"),
])
def test_invalid_configuration_names_the_faulty_key(data: Any, message: str) -> None:
    with pytest.raises(ConfigError, match=message.replace("(", r"\(")):
        parse_config(data, "rules.yaml")


def test_threshold_at_share_limit_of_one_is_accepted() -> None:
    assert parse_config(changed("rules.R5.threshold", 1), "test").rules["R5"].threshold == 1.0


def test_disabled_rule_is_read() -> None:
    assert parse_config(changed("rules.R2.enabled", False), "test").rules["R2"].enabled is False


# --- Reading the file ---------------------------------------------------------------------


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.yaml")


def test_directory_instead_of_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not a file"):
        load_config(tmp_path)


def test_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text("", encoding="utf-8")
    with pytest.raises(ConfigError, match="empty"):
        load_config(path)


def test_invalid_yaml_syntax_gives_the_line(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_text("window_seconds: 60\nrules: [\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML at line"):
        load_config(path)


def test_file_that_is_not_text(tmp_path: Path) -> None:
    path = tmp_path / "rules.yaml"
    path.write_bytes(b"\xff\xfe\x00\x81")
    with pytest.raises(ConfigError, match="cannot be read"):
        load_config(path)


def test_yaml_cannot_run_code(tmp_path: Path) -> None:
    # With yaml.load this tag would call a Python function; safe_load refuses it.
    path = tmp_path / "rules.yaml"
    path.write_text("window_seconds: !!python/object/apply:os.getcwd []\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load_config(path)
