"""Tests for lab/comparison.py and the comparison notebook."""

import os
from math import inf, log2
from pathlib import Path

import nbformat
import numpy as np
import pytest
from nbclient import NotebookClient

from dnsexfil.config import DEFAULT_CONFIG_PATH
from lab.comparison import (Limits, apply_limits, binary_metrics, choose_limits,
                            choose_probability, judge_capture, malicious_probability, measure,
                            read_names)
from lab.generate_pcaps import CaptureSummary

NOTEBOOK = Path("notebooks/comparison.ipynb")
MODEL = Path("models/classifier.joblib")
NOTEBOOK_DATA = [Path("data/processed") / f"{name}.csv" for name in (
    "train", "validation", "test", "test_unseen_families", "test_unseen_tool")]
NOTEBOOK_DATA += [Path("data/raw/graphtunnel") / f"{name}.pcap"
                  for name in ("iodine-NULL", "dnscat2-mx", "dns2tcp-txt")]


def booleans(text: str) -> np.ndarray:
    return np.array([char == "1" for char in text])


def test_binary_metrics_match_a_calculation_by_hand() -> None:
    # 6 malicious names, 4 detected; 4 legitimate names, 1 false alarm.
    result = binary_metrics(booleans("1111110000"), booleans("1111001000"))
    assert (result.true_positives, result.false_negatives) == (4, 2)
    assert (result.false_positives, result.true_negatives) == (1, 3)
    assert result.precision == pytest.approx(4 / 5)
    assert result.recall == pytest.approx(4 / 6)
    assert result.f1 == pytest.approx(8 / 11)  # 2 x 4 / (2 x 4 + 1 + 2)
    assert result.false_alarm_rate == pytest.approx(1 / 4)
    assert result.balanced_accuracy == pytest.approx((4 / 6 + 3 / 4) / 2)


def test_metrics_without_any_detection_do_not_divide_by_zero() -> None:
    result = binary_metrics(booleans("11"), booleans("00"))
    assert (result.precision, result.recall, result.f1, result.false_alarm_rate) == (0, 0, 0, 0)


def test_measure_reads_the_same_text_as_the_model() -> None:
    # The suffix and the dots are ignored: "ab12".
    assert measure(["AB.12.com"]).tolist() == [[4, log2(4), 0.5]]
    assert measure([""]).tolist() == [[0, 0, 0]]
    assert measure([]).shape == (0, 3)


def test_one_reached_limit_is_enough() -> None:
    measures = np.array([[10, 1.0, 0.0], [9, 3.0, 0.0], [9, 1.0, 0.5], [9, 2.9, 0.4]])
    assert apply_limits(measures, Limits(10, 3.0, 0.5)).tolist() == [True, True, True, False]
    assert not apply_limits(measures, Limits(inf, inf, inf)).any()


def test_chosen_limits_separate_what_can_be_separated() -> None:
    measures = np.array([[5, 2.0, 0.0], [7, 2.0, 0.0], [30, 2.0, 0.0], [40, 2.0, 0.0]])
    malicious = booleans("0011")
    assert np.array_equal(apply_limits(measures, choose_limits(measures, malicious)), malicious)


def test_chosen_limits_respect_the_false_alarm_rate() -> None:
    # One legitimate name out of four is longer than three of the malicious names.
    measures = np.array([[5, 2.0, 0], [5, 2.0, 0], [5, 2.0, 0], [30, 2.0, 0],
                         [20, 2.0, 0], [20, 2.0, 0], [20, 2.0, 0], [50, 2.0, 0]])
    malicious = booleans("00001111")

    def result(rate: float | None) -> tuple[float, float]:
        limits = choose_limits(measures, malicious, rate)
        metrics = binary_metrics(malicious, apply_limits(measures, limits))
        return metrics.recall, metrics.false_alarm_rate

    assert result(None) == (1.0, 0.25)
    assert result(0.25) == (1.0, 0.25)
    assert result(0.0) == (0.25, 0.0)


def test_chosen_probability_separates_the_classes() -> None:
    probabilities = np.array([0.1, 0.3, 0.6, 0.9])
    limit = choose_probability(probabilities, booleans("0011"))
    assert 0.3 < limit <= 0.6


def test_malicious_probability_adds_tunnel_and_dga() -> None:
    class FakeModel:
        def predict_proba(self, names: list[str]) -> np.ndarray:
            return np.array([[0.2, 0.5, 0.3]])

    assert malicious_probability(FakeModel(), ["x"]) == pytest.approx([0.8])


def test_read_names(tmp_path: Path) -> None:
    path = tmp_path / "names.csv"
    path.write_text("name,label,source,family\nnull,legit,umbrella,\nx.com,dga,chrmor,tinba\n",
                    encoding="utf-8")
    data = read_names(path)
    assert data.names == ["null", "x.com"]
    assert data.malicious.tolist() == [False, True]
    assert data.families.tolist() == ["", "tinba"]


def test_judge_capture_compares_both_modes(
        generated: tuple[Path, dict[str, CaptureSummary]]) -> None:
    folder, _ = generated
    rules_only, with_model = judge_capture(folder / "tunnel.pcap", DEFAULT_CONFIG_PATH, MODEL)
    assert rules_only == [60, 60, 60]
    assert with_model == [100, 100, 100]


# --- Notebook -----------------------------------------------------------------------------


def printed_text(notebook: nbformat.NotebookNode) -> list[str]:
    return [output.text for cell in notebook.cells for output in cell.get("outputs", [])
            if output.output_type == "stream"]


def test_notebook_runs_and_prints_the_saved_numbers() -> None:
    missing = [str(path) for path in NOTEBOOK_DATA if not path.is_file()]
    if missing:
        pytest.skip(f"the datasets are not published; missing: {', '.join(missing)}")
    saved = nbformat.read(NOTEBOOK, as_version=4)
    expected = printed_text(saved)
    assert expected, "the notebook must be saved with its results"
    # The client replaces the outputs in memory only: the file is not modified.
    NotebookClient(saved, timeout=300,
                   resources={"metadata": {"path": str(NOTEBOOK.parent)}}).execute()
    assert printed_text(saved) == expected


def test_notebook_contains_no_personal_path() -> None:
    text = NOTEBOOK.read_text(encoding="utf-8")
    assert os.path.expanduser("~").replace("\\", "\\\\") not in text
    assert "site-packages" not in text
