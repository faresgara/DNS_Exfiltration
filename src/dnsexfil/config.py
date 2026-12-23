"""Load and validate config/rules.yaml.

Every problem gives one sentence naming the faulty key, so that a typo never silently changes
the detection. The file is read with yaml.safe_load: yaml.load can run code hidden in a YAML
file, safe_load only builds plain data.
"""

import math
from pathlib import Path

import yaml

from dnsexfil.records import Config, RuleConfig
from dnsexfil.rules import ALL_RULES

DEFAULT_CONFIG_PATH = Path("config/rules.yaml")
TOP_LEVEL_KEYS = ("window_seconds", "min_samples", "rules")
RULE_KEYS = ("enabled", "threshold", "weight")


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
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ConfigError(f"{path}: cannot be read as UTF-8 text ({error})") from error
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark is not None else ""
        raise ConfigError(f"{path}: invalid YAML{where}") from error
    return parse_config(data, str(path))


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
    return Config(window_seconds=window_seconds, min_samples=min_samples, rules=rules)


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
