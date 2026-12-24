"""Classifier versus simple thresholds (BF11): the functions of notebooks/comparison.ipynb.

The opponent of the classifier is a checklist: a name is malicious when its length, its entropy
or its share of digits reaches a limit. Both read the same text (``model_text``), and both get
their best settings from the validation set, never from a test set.
"""

import csv
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import product
from math import inf
from pathlib import Path

import numpy as np

from dnsexfil.analysis import analyse_packets
from dnsexfil.capture import read_pcap
from dnsexfil.classifier import DomainClassifier, load_model, model_text
from dnsexfil.config import load_config
from dnsexfil.features import digit_ratio, shannon_entropy
from dnsexfil.pipeline import judge_window
from dnsexfil.records import Verdict, WindowResult

# Limits tried by choose_limits. "inf" switches a criterion off.
LENGTHS = (*range(4, 61, 2), inf)
ENTROPIES = (*(step / 10 for step in range(15, 51)), inf)
DIGIT_RATIOS = (*(step / 20 for step in range(1, 21)), inf)


@dataclass(frozen=True, slots=True)
class NameSet:
    """The columns of a dataset file."""

    names: list[str]
    labels: np.ndarray
    sources: np.ndarray
    families: np.ndarray

    @property
    def malicious(self) -> np.ndarray:
        """True for tunnel and dga: the thresholds cannot tell one from the other."""
        return self.labels != "legit"


@dataclass(frozen=True, slots=True)
class Limits:
    """The simple thresholds. A name is malicious as soon as one limit is reached."""

    length: float
    entropy: float
    digits: float


@dataclass(frozen=True, slots=True)
class BinaryMetrics:
    """Counts of a "malicious or legitimate" decision, and what is computed from them."""

    true_positives: int  # malicious, detected
    false_negatives: int  # malicious, missed
    false_positives: int  # legitimate, called malicious: a false alarm
    true_negatives: int  # legitimate, accepted

    @property
    def precision(self) -> float:
        """Share of the detected names that are really malicious."""
        return _ratio(self.true_positives, self.true_positives + self.false_positives)

    @property
    def recall(self) -> float:
        """Share of the malicious names that are detected."""
        return _ratio(self.true_positives, self.true_positives + self.false_negatives)

    @property
    def f1(self) -> float:
        """One number for precision and recall together."""
        return _ratio(2 * self.true_positives,
                      2 * self.true_positives + self.false_positives + self.false_negatives)

    @property
    def false_alarm_rate(self) -> float:
        """Share of the legitimate names called malicious."""
        return _ratio(self.false_positives, self.false_positives + self.true_negatives)

    @property
    def balanced_accuracy(self) -> float:
        """Average of the attacks detected and the legitimate names accepted.

        Used to choose settings instead of F1: with two malicious names for one legitimate,
        answering "malicious" every time already gives an F1 of 0.80, but only 0.50 here.
        """
        return (self.recall + 1 - self.false_alarm_rate) / 2


def _ratio(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


def read_names(path: Path) -> NameSet:
    """Read a file written by lab/build_dataset.py."""
    with Path(path).open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    return NameSet([row["name"] for row in rows], np.array([row["label"] for row in rows]),
                   np.array([row["source"] for row in rows]),
                   np.array([row["family"] for row in rows]))


def binary_metrics(malicious: np.ndarray, detected: np.ndarray) -> BinaryMetrics:
    """Compare the truth with a decision, both as arrays of True/False."""
    return BinaryMetrics(true_positives=int(np.sum(malicious & detected)),
                         false_negatives=int(np.sum(malicious & ~detected)),
                         false_positives=int(np.sum(~malicious & detected)),
                         true_negatives=int(np.sum(~malicious & ~detected)))


# --- Simple thresholds --------------------------------------------------------------------


def measure(names: Sequence[str]) -> np.ndarray:
    """One row per name: length, entropy, share of digits. Dots are ignored, as in R1, R2."""
    texts = [model_text(name).replace(".", "") for name in names]
    return np.array([(len(text), shannon_entropy(text), digit_ratio(text)) for text in texts],
                    dtype=float).reshape(-1, 3)


def apply_limits(measures: np.ndarray, limits: Limits) -> np.ndarray:
    """True for each name that reaches at least one limit."""
    return ((measures[:, 0] >= limits.length) | (measures[:, 1] >= limits.entropy)
            | (measures[:, 2] >= limits.digits))


def choose_limits(measures: np.ndarray, malicious: np.ndarray,
                  max_false_alarm_rate: float | None = None) -> Limits:
    """Try every combination of limits and keep the best one for the checklist.

    Best means the highest balanced accuracy or, with ``max_false_alarm_rate``, the highest
    recall among the combinations that do not exceed this rate.
    """
    best, best_value = Limits(inf, inf, inf), -1.0
    for length, entropy, digits in product(LENGTHS, ENTROPIES, DIGIT_RATIOS):
        limits = Limits(length, entropy, digits)
        result = binary_metrics(malicious, apply_limits(measures, limits))
        if max_false_alarm_rate is None:
            value = result.balanced_accuracy
        elif result.false_alarm_rate <= max_false_alarm_rate:
            value = result.recall
        else:
            continue
        if value > best_value:
            best, best_value = limits, value
    return best


# --- Classifier ---------------------------------------------------------------------------


def malicious_probability(model: DomainClassifier, names: Sequence[str]) -> np.ndarray:
    """P(tunnel) + P(dga) of each name."""
    return model.predict_proba(names)[:, 1:].sum(axis=1)


def choose_probability(probabilities: np.ndarray, malicious: np.ndarray) -> float:
    """The limit on the probability that gives the highest balanced accuracy."""
    candidates = [step / 100 for step in range(1, 100)]
    return max(candidates, key=lambda limit: binary_metrics(
        malicious, probabilities >= limit).balanced_accuracy)


# --- Complete detector --------------------------------------------------------------------


def judge_capture(path: Path, config_path: Path, model_path: Path
                  ) -> tuple[list[int], list[int]]:
    """The best score of every window of a capture: rules only, then rules and classifier."""
    config, model = load_config(config_path), load_model(model_path)
    rules_only: list[int] = []
    with_model: list[int] = []

    def on_window(window: WindowResult, verdicts: list[Verdict]) -> None:
        with_model.append(max(verdict.score for verdict in verdicts))
        rules_only.append(max(verdict.score for verdict in judge_window(window, config)))

    analyse_packets(read_pcap(path), config, on_window=on_window, model=model)
    return rules_only, with_model
