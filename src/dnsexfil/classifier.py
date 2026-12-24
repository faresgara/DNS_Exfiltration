"""Domain name classifier (BF6, BF10): legit, tunnel or dga, from the characters of the name.

A name is cut into groups of 2 to 4 characters (n-grams). TF-IDF gives more weight to the rare
groups, and a logistic regression turns the weights into three probabilities. Simple on purpose:
it trains fast, and the weight of every n-gram can be read.
"""

import csv
import platform
import warnings
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support
from sklearn.pipeline import Pipeline

from dnsexfil.domains import split_name

CLASSES = ("legit", "tunnel", "dga")  # also the column order of the probabilities
RANDOM_STATE = 42
NGRAM_RANGE = (2, 4)
MAX_NGRAMS = 50_000  # the most frequent n-grams; keeps the model small and fast
MODEL_FORMAT = 1


class DatasetError(Exception):
    """A dataset file that cannot be used. The message is shown to the user as is."""


class ModelError(Exception):
    """A model file that cannot be used. The message is shown to the user as is."""


@dataclass(frozen=True, slots=True)
class Metrics:
    """Results on a labelled set. Every table follows the order of CLASSES."""

    names: int
    accuracy: float
    precision: dict[str, float]
    recall: dict[str, float]
    f1: dict[str, float]
    confusion: list[list[int]]  # rows = true class, columns = predicted class


@dataclass
class DomainClassifier:
    """A trained model with the information needed to load it safely later."""

    pipeline: Pipeline
    versions: dict[str, str]
    training_names: int
    metrics: Metrics | None = field(default=None)  # on the validation set

    def predict_proba(self, names: Sequence[str]) -> np.ndarray:
        """Probabilities of a batch of names: one row per name, columns as in CLASSES."""
        if not names:
            return np.empty((0, len(CLASSES)))
        probabilities = self.pipeline.predict_proba([model_text(name) for name in names])
        columns = [list(self.pipeline.classes_).index(label) for label in CLASSES]
        return probabilities[:, columns]

    def predict(self, names: Sequence[str]) -> list[str]:
        """The most probable class of each name."""
        return [CLASSES[index] for index in self.predict_proba(names).argmax(axis=1)]


def model_text(name: str) -> str:
    """What the model reads: the name in lower case, without its public suffix.

    Without the suffix, the model cannot learn a shortcut such as ".biz is malicious". A DGA's
    random part is the registered domain itself, so that part is kept. Lower case, because
    iodine mixes upper and lower case while the lists of legitimate names have none.
    """
    labels = [label for label in name.lower().split(".") if label]
    suffix = split_name(labels).suffix
    kept = labels[:len(labels) - len(suffix.split("."))] if suffix else labels
    return ".".join(kept)


def read_dataset(path: Path) -> tuple[list[str], list[str]]:
    """Read the names and labels of a dataset CSV written by lab/build_dataset.py.

    The csv module is used rather than pandas, which would read a domain called "null" or
    "nan" as a missing value.
    """
    path = Path(path)
    if not path.is_file():
        raise DatasetError(f"Dataset not found: {path}")
    names, labels = [], []
    try:
        with path.open(encoding="utf-8", newline="") as file:
            reader = csv.DictReader(file)
            if not {"name", "label"} <= set(reader.fieldnames or ()):
                raise DatasetError(f"{path} must have the columns 'name' and 'label'")
            for row in reader:
                if row["label"] not in CLASSES:
                    raise DatasetError(f"{path}, line {reader.line_num}: unknown label "
                                       f"{row['label']!r}")
                names.append(row["name"])
                labels.append(row["label"])
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        raise DatasetError(f"Cannot read {path}: {error}") from error
    return names, labels


def train(names: Sequence[str], labels: Sequence[str]) -> DomainClassifier:
    """Train the model. The same data always gives the same model."""
    missing = [label for label in CLASSES if label not in set(labels)]
    if missing:
        raise DatasetError(f"The training data has no name labelled: {', '.join(missing)}")
    pipeline = Pipeline([
        # sublinear_tf: an n-gram seen 10 times in a name is not 10 times more important.
        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=NGRAM_RANGE, lowercase=False,
                                  max_features=MAX_NGRAMS, sublinear_tf=True)),
        ("regression", LogisticRegression(max_iter=1000, random_state=RANDOM_STATE)),
    ])
    try:
        pipeline.fit([model_text(name) for name in names], list(labels))
    except ValueError as error:  # for example, only empty names
        raise DatasetError(f"Cannot train on this data: {error}") from error
    return DomainClassifier(pipeline, library_versions(), len(names))


def evaluate(model: DomainClassifier, names: Sequence[str], labels: Sequence[str]) -> Metrics:
    """Compare the predictions with the true labels."""
    return compute_metrics(labels, model.predict(names))


def compute_metrics(labels: Sequence[str], predicted: Sequence[str]) -> Metrics:
    """Precision, recall, F1 and confusion matrix from true and predicted labels."""
    precision, recall, f1, _ = precision_recall_fscore_support(
        labels, predicted, labels=CLASSES, average=None, zero_division=0)
    matrix = confusion_matrix(labels, predicted, labels=CLASSES)
    return Metrics(
        names=len(labels),
        accuracy=float(np.trace(matrix) / matrix.sum()),
        precision=dict(zip(CLASSES, map(float, precision))),
        recall=dict(zip(CLASSES, map(float, recall))),
        f1=dict(zip(CLASSES, map(float, f1))),
        confusion=matrix.tolist(),
    )


def library_versions() -> dict[str, str]:
    """The versions that decide whether a saved model can be loaded."""
    return {"python": platform.python_version(), "scikit-learn": sklearn.__version__,
            "numpy": np.__version__}


def save_model(model: DomainClassifier, path: Path) -> None:
    """Save the model with joblib, creating the folder if needed."""
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"format": MODEL_FORMAT, "model": model}, path, compress=3)
    except OSError as error:
        raise ModelError(f"Cannot write the model {path}: {error.strerror}") from error


def load_model(path: Path) -> DomainClassifier:
    """Load a model saved by ``save_model``.

    Only load files produced by this project: loading a joblib file can execute code.
    """
    path = Path(path)
    if not path.is_file():
        raise ModelError(f"Model not found: {path}")
    try:
        with warnings.catch_warnings():
            # scikit-learn only warns about another version; it is refused below instead.
            warnings.simplefilter("ignore")
            content = joblib.load(path)
    except Exception as error:  # a damaged file can raise almost any exception
        raise ModelError(f"Not a valid model file: {path} (damaged, or trained with other "
                         "library versions)") from error
    if not isinstance(content, dict) or content.get("format") != MODEL_FORMAT:
        raise ModelError(f"Not a model of this program: {path}")
    model = content.get("model")
    if not isinstance(model, DomainClassifier):
        raise ModelError(f"Not a model of this program: {path}")
    saved = model.versions["scikit-learn"]
    if saved != sklearn.__version__:
        raise ModelError(f"{path} was trained with scikit-learn {saved}, but "
                         f"{sklearn.__version__} is installed. Train the model again")
    return model
