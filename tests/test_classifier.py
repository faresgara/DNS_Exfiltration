"""Tests for the domain name classifier and the train command."""

import json
import random
import subprocess
import sys
from pathlib import Path

import joblib
import numpy as np
import pytest

from dnsexfil import classifier
from dnsexfil.classifier import (CLASSES, DatasetError, DomainClassifier, ModelError,
                                 compute_metrics, load_model, model_text, read_dataset,
                                 save_model, train)
from dnsexfil.cli import main

NAMES = ["www.google.com", "mail.example.org", "a1b2c3d4e5f6a7b8c9d0.tunnel.test",
         "qxkvzjwpt.com", "", "a", "\xbd\xe9\xff.tunnel.test"]

Data = tuple[list[str], list[str]]


def tiny_data(seed: int = 1, size: int = 60) -> Data:
    """Easy names of the three classes."""
    rng = random.Random(seed)
    words = ["mail", "shop", "news", "cloud", "photo", "music", "travel", "school"]

    def text(alphabet: str, length: int) -> str:
        return "".join(rng.choices(alphabet, k=length))

    names, labels = [], []
    for _ in range(size):
        names += [f"www.{rng.choice(words)}{rng.choice(words)}.com",
                  f"{text('0123456789abcdef', 50)}.{rng.choice(words)}.org",
                  f"{text('bcdfghjklmnpqrstvwxz', 14)}.net"]
        labels += CLASSES
    return names, labels


def write_csv(path: Path, data: Data) -> Path:
    lines = [f"{name},{label},test," for name, label in zip(*data)]
    path.write_text("\n".join(["name,label,source,family", *lines]) + "\n", encoding="utf-8")
    return path


@pytest.fixture(scope="module")
def model() -> DomainClassifier:
    return train(*tiny_data())


@pytest.mark.parametrize("name, expected", [
    ("www.google.com", "www.google"),
    ("WWW.Google.CO.UK", "www.google"),
    ("qxkvzjwpt.biz", "qxkvzjwpt"),  # a DGA's random part is kept
    ("abc.tunnel.test", "abc.tunnel"),
    ("localhost", "localhost"),
    ("com", ""),
    ("", ""),
])
def test_model_text_removes_only_the_public_suffix(name: str, expected: str) -> None:
    assert model_text(name) == expected


def test_probabilities_add_up_to_one(model: DomainClassifier) -> None:
    probabilities = model.predict_proba(NAMES)
    assert probabilities.shape == (len(NAMES), 3)
    assert np.allclose(probabilities.sum(axis=1), 1)
    assert (probabilities >= 0).all()


def test_columns_follow_the_order_of_classes(model: DomainClassifier) -> None:
    # scikit-learn sorts the classes alphabetically: dga, legit, tunnel.
    names, labels = tiny_data(seed=2, size=20)
    best = model.predict_proba(names).argmax(axis=1)
    assert [CLASSES[index] for index in best] == labels
    assert model.predict(names) == labels


@pytest.mark.parametrize("name", ["", "a", ".", "..", "\xbd\xe9\xff", "x" * 5000, "a b\x00\n"])
def test_unusual_names_do_not_crash(model: DomainClassifier, name: str) -> None:
    assert model.predict([name])[0] in CLASSES


def test_no_name_gives_no_row(model: DomainClassifier) -> None:
    assert model.predict_proba([]).shape == (0, 3)
    assert model.predict([]) == []


def test_saved_model_gives_identical_predictions(model: DomainClassifier, tmp_path: Path) -> None:
    path = tmp_path / "folder" / "model.joblib"
    save_model(model, path)
    loaded = load_model(path)
    assert np.array_equal(loaded.predict_proba(NAMES), model.predict_proba(NAMES))
    assert loaded.versions == model.versions


def test_same_data_gives_the_same_model(model: DomainClassifier) -> None:
    assert np.array_equal(train(*tiny_data()).predict_proba(NAMES), model.predict_proba(NAMES))


def test_metrics_match_a_calculation_by_hand() -> None:
    labels = ["legit"] * 4 + ["tunnel"] * 4 + ["dga"] * 2
    predicted = ["legit"] * 3 + ["dga"] + ["tunnel"] * 2 + ["legit"] * 2 + ["dga"] * 2
    metrics = compute_metrics(labels, predicted)
    assert metrics.confusion == [[3, 0, 1], [2, 2, 0], [0, 0, 2]]
    assert metrics.accuracy == pytest.approx(7 / 10)
    assert metrics.recall == pytest.approx({"legit": 3 / 4, "tunnel": 2 / 4, "dga": 1})
    assert metrics.precision == pytest.approx({"legit": 3 / 5, "tunnel": 1, "dga": 2 / 3})
    assert metrics.f1["tunnel"] == pytest.approx(2 / 3)


@pytest.mark.parametrize("names, labels, message", [
    (["a.com", "b.com"], ["legit", "tunnel"], "dga"),
    ([], [], "legit"),
    (["", "", ""], list(CLASSES), "Cannot train"),
])
def test_unusable_training_data_is_reported(names: list[str], labels: list[str],
                                            message: str) -> None:
    with pytest.raises(DatasetError, match=message):
        train(names, labels)


def test_dataset_keeps_names_that_look_like_missing_values(tmp_path: Path) -> None:
    path = write_csv(tmp_path / "d.csv", (["null", "nan", "\xbd.com"], list(CLASSES)))
    assert read_dataset(path) == (["null", "nan", "\xbd.com"], list(CLASSES))


@pytest.mark.parametrize("content, message", [
    (b"", "must have the columns"),
    (b"domain,class\na.com,legit\n", "must have the columns"),
    (b"name,label\na.com,legit\nb.com,virus\n", "line 3: unknown label 'virus'"),
    (b"name,label\n\xff\xfe,legit\n", "Cannot read"),
])
def test_bad_dataset_is_reported(tmp_path: Path, content: bytes, message: str) -> None:
    path = tmp_path / "bad.csv"
    path.write_bytes(content)
    with pytest.raises(DatasetError, match=message):
        read_dataset(path)


def test_bad_model_files_are_reported(tmp_path: Path) -> None:
    path = tmp_path / "model.joblib"
    with pytest.raises(ModelError, match="not found"):
        load_model(path)
    path.write_bytes(b"this is not a model")
    with pytest.raises(ModelError, match="Not a valid model"):
        load_model(path)
    for other in ([1, 2, 3], {"format": 1}, {"format": 99, "model": None}):
        joblib.dump(other, path)
        with pytest.raises(ModelError, match="Not a model of this program"):
            load_model(path)


def test_model_of_another_scikit_learn_version_is_refused(
        model: DomainClassifier, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "model.joblib"
    save_model(model, path)
    monkeypatch.setattr(classifier.sklearn, "__version__", "0.0.1")
    with pytest.raises(ModelError, match="Train the model again"):
        load_model(path)


# --- train command ------------------------------------------------------------------------


def test_train_command_saves_the_model_and_its_metrics(
        tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data = write_csv(tmp_path / "train.csv", tiny_data())
    write_csv(tmp_path / "validation.csv", tiny_data(seed=2, size=10))
    output = tmp_path / "models" / "model.joblib"
    assert main(["train", "--data", str(data), "--output", str(output)]) == 0
    printed = capsys.readouterr().out
    assert "180 names" in printed
    assert "Confusion matrix" in printed

    model = load_model(output)
    saved = json.loads((tmp_path / "models/model.metrics.json").read_text(encoding="utf-8"))
    assert saved["training_names"] == model.training_names == 180
    assert saved["versions"] == model.versions
    assert saved["validation"]["names"] == 30
    assert saved["validation"]["recall"] == model.metrics.recall


def test_train_command_accepts_another_validation_file(tmp_path: Path) -> None:
    data = write_csv(tmp_path / "train.csv", tiny_data())
    other = write_csv(tmp_path / "other.csv", tiny_data(seed=3, size=5))
    output = tmp_path / "model.joblib"
    assert main(["train", "--data", str(data), "--output", str(output),
                 "--validation", str(other)]) == 0
    assert load_model(output).metrics.names == 15


@pytest.mark.parametrize("problem, message", [
    ("no data", "Dataset not found"),
    ("no validation", "validation.csv"),
    ("empty validation", "validation file is empty"),
    ("wrong output", "must end with .joblib"),
])
def test_train_command_errors_are_clear(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                                        problem: str, message: str) -> None:
    data = tmp_path / "train.csv"
    if problem != "no data":
        write_csv(data, tiny_data(size=5))
    if problem != "no validation":
        rows = ([], []) if problem == "empty validation" else tiny_data(size=2)
        write_csv(tmp_path / "validation.csv", rows)
    output = data if problem == "wrong output" else tmp_path / "model.joblib"
    before = data.read_bytes() if data.exists() else None

    assert main(["train", "--data", str(data), "--output", str(output)]) == 1
    error = capsys.readouterr().err
    assert error.startswith("error: ") and message in error
    assert not (tmp_path / "model.joblib").exists()
    assert (data.read_bytes() if data.exists() else None) == before


def test_other_commands_do_not_load_scikit_learn() -> None:
    code = "import sys, dnsexfil.cli; sys.exit('sklearn' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0
