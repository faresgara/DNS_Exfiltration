"""Load and validate config/rules.yaml.

Every problem gives one sentence naming the faulty key, so that a typo never silently changes
the detection. The file is read with yaml.safe_load: yaml.load can run code hidden in a YAML
file, safe_load only builds plain data.
"""

import math
from pathlib import Path

import yaml

from dnsexfil.records import Config, RuleConfig, ScoreConfig
from dnsexfil.rules import ALL_RULES

DEFAULT_CONFIG_PATH = Path("config/rules.yaml")
TOP_LEVEL_KEYS = ("window_seconds", "min_samples", "rules", "score")
RULE_KEYS = ("enabled", "threshold", "weight")
SCORE_KEYS = ("rule_points_cap", "model_points_max", "malicious_probability",
              "names_for_full_model_points", "levels")
LEVEL_KEYS = ("suspect", "critical")
MAX_SCORE = 100
# The real file is about 4 KB. The limit stops a huge upload from being parsed at all.
MAX_CONFIG_BYTES = 100_000


class ConfigError(Exception):
    """An invalid configuration. The message is shown to the user as is."""


def load_config(path: Path) -> Config:
    """Read and validate a rules file. Raises ConfigError with a clear message."""
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"Configuration file not found: {path}")
    if not path.is_file():
        raise ConfigError(f"Configuration path is not a file: {path}")
    try:
        content = path.read_bytes()
    except OSError as error:
        raise ConfigError(f"{path}: cannot be read ({error.strerror})") from error
    return config_from_bytes(content, str(path))


def config_from_bytes(content: bytes, source: str) -> Config:
    """Validate the raw content of a rules file, for example one uploaded in the interface.

    ``source`` names the file in error messages.
    """
    if len(content) > MAX_CONFIG_BYTES:
        raise ConfigError(f"{source}: too large for a rules file "
                          f"({len(content)} bytes, limit {MAX_CONFIG_BYTES})")
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ConfigError(f"{source}: cannot be read as UTF-8 text ({error})") from error
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        raise ConfigError(f"{source}: invalid YAML{where}") from error
    return parse_config(data, source)


def parse_config(data: object, source: str) -> Config:
    """Validate the content of a rules file, already read as Python data."""
    if data is None:
        raise ConfigError(f"{source}: the file is empty")
    top = _mapping(data, "the file", source)
    _check_keys(top, TOP_LEVEL_KEYS, "", source)

    window_seconds = _number(top, "window_seconds", source)
    if window_seconds == 0:
        raise ConfigError(f"{source}: window_seconds must be positive, got 0")
    min_samples = _whole_number(top, "min_samples", source)

    rules_data = _mapping(top["rules"], "rules", source)
    for rule_id in rules_data:
        if rule_id not in ALL_RULES:
            raise ConfigError(f"{source}: unknown rule {rule_id!r} "
                              f"(known rules: {', '.join(ALL_RULES)})")
    rules = {}
    for rule_id, definition in ALL_RULES.items():
        if rule_id not in rules_data:
            raise ConfigError(f"{source}: rules.{rule_id} is missing")
        path = f"rules.{rule_id}"
        rule = _mapping(rules_data[rule_id], path, source)
        _check_keys(rule, RULE_KEYS, f"{path}.", source)
        threshold = _number(rule, "threshold", source, path)
        if definition.is_share and threshold > 1:
            raise ConfigError(f"{source}: {path}.threshold is a share and must be between "
                              f"0 and 1 (0.5 means 50 %), got {threshold:g}")
        rules[rule_id] = RuleConfig(
            enabled=_boolean(rule, "enabled", source, path),
            threshold=threshold,
            weight=_whole_number(rule, "weight", source, path),
        )
    return Config(window_seconds=window_seconds, min_samples=min_samples, rules=rules,
                  score=_parse_score(top["score"], source))


def _parse_score(data: object, source: str) -> ScoreConfig:
    """Validate the ``score`` section."""
    score = _mapping(data, "score", source)
    _check_keys(score, SCORE_KEYS, "score.", source)
    levels = _mapping(score["levels"], "score.levels", source)
    _check_keys(levels, LEVEL_KEYS, "score.levels.", source)

    points = {key: _whole_number(score, key, source, "score")
              for key in ("rule_points_cap", "model_points_max")}
    for key, value in points.items():
        if value > MAX_SCORE:
            raise ConfigError(f"{source}: score.{key} must be at most {MAX_SCORE}, got {value}")
    probability = _number(score, "malicious_probability", source, "score")
    if probability > 1:
        raise ConfigError(f"{source}: score.malicious_probability is a probability and must "
                          f"be between 0 and 1, got {probability:g}")
    names = _whole_number(score, "names_for_full_model_points", source, "score")
    if names == 0:
        # It divides the number of names: 0 would make no sense (and divide by zero).
        raise ConfigError(f"{source}: score.names_for_full_model_points must be at least 1")
    suspect = _whole_number(levels, "suspect", source, "score.levels")
    critical = _whole_number(levels, "critical", source, "score.levels")
    if not 0 < suspect < critical <= MAX_SCORE:
        raise ConfigError(f"{source}: score.levels must satisfy 0 < suspect < critical <= "
                          f"{MAX_SCORE}, got suspect {suspect} and critical {critical}")
    return ScoreConfig(
        rule_points_cap=points["rule_points_cap"],
        model_points_max=points["model_points_max"],
        malicious_probability=probability,
        names_for_full_model_points=names,
        suspect=suspect,
        critical=critical,
    )


# --- Small checks, each naming the key it checks ------------------------------------------


def _mapping(value: object, name: str, source: str) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{source}: {name} must be a mapping of 'key: value' lines")
    return value


def _check_keys(mapping: dict, expected: tuple[str, ...], prefix: str, source: str) -> None:
    """Refuse missing keys, and unknown keys (often a typo such as 'treshold')."""
    for key in expected:
        if key not in mapping:
            raise ConfigError(f"{source}: {prefix}{key} is missing")
    for key in mapping:
        if key not in expected:
            raise ConfigError(f"{source}: unknown key {prefix}{key} "
                              f"(expected: {', '.join(expected)})")


def _full_key(key: str, parent: str) -> str:
    return f"{parent}.{key}" if parent else key


def _number(mapping: dict, key: str, source: str, parent: str = "") -> float:
    """A finite, non-negative int or float. YAML's true/false are refused: Python would
    otherwise read them as the numbers 1 and 0."""
    value = mapping[key]
    name = _full_key(key, parent)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{source}: {name} must be a number, got {value!r}")
    if not math.isfinite(value):
        raise ConfigError(f"{source}: {name} must be a finite number, got {value!r}")
    if value < 0:
        raise ConfigError(f"{source}: {name} must not be negative, got {value!r}")
    return float(value)


def _whole_number(mapping: dict, key: str, source: str, parent: str = "") -> int:
    value = mapping[key]
    name = _full_key(key, parent)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{source}: {name} must be a whole number, got {value!r}")
    if value < 0:
        raise ConfigError(f"{source}: {name} must not be negative, got {value!r}")
    return value


def _boolean(mapping: dict, key: str, source: str, parent: str = "") -> bool:
    value = mapping[key]
    if not isinstance(value, bool):
        raise ConfigError(f"{source}: {_full_key(key, parent)} must be true or false, "
                          f"got {value!r}")
    return value
