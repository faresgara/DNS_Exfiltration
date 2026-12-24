"""Tests for the complete detector: rules and classifier together.

The capture tests use the delivered rules and the delivered model, as in the demonstration.
"""

import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

import numpy as np
import pytest

from dnsexfil import classifier
from dnsexfil.analysis import AnalysisResult, analyse_packets
from dnsexfil.capture import read_pcap
from dnsexfil.classifier import DomainClassifier, load_model, save_model
from dnsexfil.cli import main
from dnsexfil.config import DEFAULT_CONFIG_PATH, load_config
from dnsexfil.pipeline import judge_window
from dnsexfil.records import Config, GroupStats, MachineStats, WindowResult
from lab.generate_pcaps import DGA_HOST, NORMAL_HOST, TUNNEL_HOST, CaptureSummary

MODEL_PATH = Path("models/classifier.joblib")
Generated = tuple[Path, dict[str, CaptureSummary]]


@pytest.fixture(scope="module")
def rules() -> Config:
    return load_config(DEFAULT_CONFIG_PATH)


@pytest.fixture(scope="module")
def model() -> DomainClassifier:
    return load_model(MODEL_PATH)


class FakeModel:
    """Chosen probabilities (legit, tunnel, dga) for chosen names; the others are legit."""

    def __init__(self, answers: dict[str, tuple[float, float, float]]) -> None:
        self.answers = answers
        self.batches: list[list[str]] = []

    def predict_proba(self, names: Sequence[str]) -> np.ndarray:
        self.batches.append(list(names))
        return np.array([self.answers.get(name, (1.0, 0.0, 0.0)) for name in names]
                        ).reshape(-1, 3)


def group(domain: str, names: tuple[str, ...]) -> GroupStats:
    return GroupStats(machine="10.0.0.1", registered_domain=domain, queries=len(names),
                      queries_per_minute=len(names), unique_subdomains=len(names),
                      txt_null_share=0.0, mean_entropy=0.0, mean_subdomain_length=0.0,
                      names=names)


def machine(names: tuple[str, ...]) -> MachineStats:
    return MachineStats(machine="10.0.0.1", responses=len(names),
                        nxdomain_responses=len(names), nxdomain_rate=1.0,
                        nxdomain_domains=len(names), nxdomain_names=names)


def analyse(path: Path, rules: Config, model: DomainClassifier | None) -> AnalysisResult:
    return analyse_packets(read_pcap(path), rules, model=model)


# --- Synthetic captures, delivered rules and model ----------------------------------------


@pytest.mark.parametrize("name, host, parent, kind", [
    ("tunnel.pcap", TUNNEL_HOST, "tunnel.test", "tunnel"),
    ("dga.pcap", DGA_HOST, None, "dga"),
])
def test_attacks_reach_critical(generated: Generated, rules: Config, model: DomainClassifier,
                                name: str, host: str, parent: str | None, kind: str) -> None:
    result = analyse(generated[0] / name, rules, model)
    top = result.rows[0]
    assert (top.host, top.level, top.parent_domain) == (host, "critical", parent)
    assert result.windows == len(result.alerts) == 3  # one alert per window, for one candidate
    for alert in result.alerts:
        assert (alert.level, alert.parent_domain) == ("critical", parent)
        assert "classified as malicious" in alert.reasons[-1]
        assert f"mainly {kind}" in alert.reasons[-1]


def test_normal_traffic_stays_normal(generated: Generated, rules: Config,
                                     model: DomainClassifier) -> None:
    result = analyse(generated[0] / "normal.pcap", rules, model)
    assert [(row.host, row.level) for row in result.rows] == [(NORMAL_HOST, "normal")]
    assert result.alerts == []


def test_rules_only_mode_never_reaches_critical(generated: Generated, rules: Config) -> None:
    result = analyse(generated[0] / "mixed.pcap", rules, None)
    levels = {row.host: (row.max_score, row.level) for row in result.rows}
    assert levels == {TUNNEL_HOST: (60, "suspect"), DGA_HOST: (50, "suspect"),
                      NORMAL_HOST: (0, "normal")}
    assert all(alert.model_points == 0 for alert in result.alerts)
    assert not any("classified" in reason for alert in result.alerts for reason in alert.reasons)


# --- Delivered weights --------------------------------------------------------------------


def test_delivered_weights_follow_the_calibration(rules: Config) -> None:
    weight = {rule_id: rule.weight for rule_id, rule in rules.rules.items()}
    suspect, critical = rules.score.suspect, rules.score.critical
    assert weight["R3"] + weight["R4"] >= suspect  # a quiet tunnel is suspect
    assert max(weight.values()) < suspect  # one rule alone never raises an alert
    # DGA: critical from half of malicious names.
    assert weight["R6"] + weight["R7"] + 0.5 * rules.score.model_points_max == critical
    assert rules.score.rule_points_cap < critical


# --- Points given by the classifier -------------------------------------------------------


def test_share_and_kind_of_malicious_names(rules: Config) -> None:
    fake = FakeModel({
        "t1.x.com": (0.1, 0.9, 0.0),
        "t2.x.com": (0.2, 0.5, 0.3),  # hesitates between two threats: still malicious (0.80)
        "d1.x.com": (0.0, 0.1, 0.9),
        "ok.x.com": (0.21, 0.79, 0.0),  # just below the limit
    })
    window = WindowResult(0.0, 60.0, (group("x.com", tuple(sorted(fake.answers))),), ())
    [verdict] = judge_window(window, rules, fake)
    assert verdict.model_points == pytest.approx(40 * (3 / 4) * (4 / 20))
    assert verdict.reasons == ("75% of 4 distinct names classified as malicious, "
                               "mainly tunnel (probability limit 80%)",)


def test_machine_level_uses_the_nxdomain_names_only(rules: Config) -> None:
    bad = tuple(f"bad{number}.com" for number in range(10))
    fake = FakeModel(dict.fromkeys(bad, (0.0, 0.0, 1.0)))
    window = WindowResult(0.0, 60.0, (group("good.com", ("www.good.com",)),), (machine(bad),))
    group_verdict, machine_verdict = judge_window(window, rules, fake)
    assert group_verdict.model_points == 0
    assert group_verdict.reasons == ()  # nothing malicious: no reason
    assert machine_verdict.model_points == pytest.approx(20)  # 40 x 1.0 x 10 / 20
    assert "mainly dga" in machine_verdict.reasons[-1]


def test_a_window_is_classified_in_one_batch(rules: Config) -> None:
    fake = FakeModel({})
    window = WindowResult(0.0, 60.0,
                          (group("a.com", ("a.com", "www.a.com")), group("b.com", ("b.com",))),
                          (machine(("b.com",)),))
    judge_window(window, rules, fake)
    assert fake.batches == [["a.com", "b.com", "www.a.com"]]  # each name once


def test_window_without_names_does_not_crash(rules: Config, model: DomainClassifier) -> None:
    window = WindowResult(0.0, 60.0, (), (machine(()),))
    [verdict] = judge_window(window, rules, model)
    assert verdict.model_points == 0


# --- --model option -----------------------------------------------------------------------


def test_pcap_command_with_the_model(generated: Generated, tmp_path: Path,
                                     capsys: pytest.CaptureFixture[str],
                                     caplog: pytest.LogCaptureFixture) -> None:
    alerts = tmp_path / "alerts.jsonl"
    assert main(["pcap", str(generated[0] / "mixed.pcap"), "--model", str(MODEL_PATH),
                 "--alerts", str(alerts), "--verbose"]) == 0
    output = capsys.readouterr().out
    assert " + model 40.0 -> score 100, critical" in output
    assert "AI  100% of" in output
    assert "rules-only" not in caplog.text
    lines = [json.loads(line) for line in alerts.read_text(encoding="utf-8").splitlines()]
    dga = [line for line in lines if line["host"] == DGA_HOST]
    assert [line["parent_domain"] for line in dga] == [None] * 3
    assert {line["level"] for line in lines} == {"critical"}


@pytest.mark.parametrize("problem, message", [
    ("missing", "Model not found"),
    ("invalid", "Not a valid model file"),
    ("version", "was trained with scikit-learn"),
])
def test_unusable_model_is_one_clear_message(
        generated: Generated, tmp_path: Path, capsys: pytest.CaptureFixture[str],
        model: DomainClassifier, monkeypatch: pytest.MonkeyPatch,
        problem: str, message: str) -> None:
    path = tmp_path / "model.joblib"
    if problem == "invalid":
        path.write_text("not a model", encoding="utf-8")
    if problem == "version":
        save_model(model, path)
        monkeypatch.setattr(classifier.sklearn, "__version__", "0.0.1")
    assert main(["pcap", str(generated[0] / "mixed.pcap"), "--model", str(path)]) == 1
    error = capsys.readouterr().err
    assert message in error
    assert "Traceback" not in error
    assert len(error.strip().splitlines()) == 1


def test_rules_only_mode_does_not_load_scikit_learn(generated: Generated) -> None:
    code = ("import sys; from dnsexfil.cli import main; "
            f"main(['pcap', {str(generated[0] / 'normal.pcap')!r}]); "
            "sys.exit('sklearn' in sys.modules)")
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, check=False)
    assert result.returncode == 0, result.stderr
