"""Tests for lab/build_dataset.py: above all, no leakage between the sets."""

import csv
import random
import zipfile
from collections import Counter
from itertools import combinations
from pathlib import Path

import pytest

from dnsexfil.classifier import model_text, read_dataset
from dnsexfil.domains import split_name
from lab import build_dataset
from lab.build_dataset import (BuildError, Row, build, put_under_domains, read_dga,
                               read_tunnel_payloads, read_umbrella, split_legit,
                               synthetic_payload, write_rows)

SIZES = {"train": 40, "validation": 10, "test": 10}
TUNNEL_FILES = {"train": {"toolA-one": 30}, "validation": {"toolA-two": 10},
                "test": {"toolA-three": 10}, "test_unseen_tool": {"toolB-one": 10}}
SETS = ["train", "validation", "test", "test_unseen_families", "test_unseen_tool"]

Sets = dict[str, list[Row]]


def random_text(rng: random.Random, length: int) -> str:
    return "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=length))


def raw_data() -> tuple[list[str], dict[str, list[str]], dict[str, list[str]]]:
    """Small fake sources, with the traps of the real ones."""
    rng = random.Random(5)
    legit = [f"{prefix}site{number}.{suffix}" for number in range(200)
             for prefix in ("", "www.", "mail.") for suffix in ("com", "fr", "co.uk")]
    legit += ["com", "shared.com"]  # a bare suffix, and a name also present in the DGA list
    dga = {family: [f"{random_text(rng, 12)}.com" for _ in range(60)]
           for family in ("known1", "known2", "hidden")}
    dga["known1"] += [name.replace(".com", ".net") for name in dga["known1"]]  # same model text
    dga["known2"].append("shared.com")
    common = [random_text(rng, 20) for _ in range(5)]  # payloads present in every capture
    payloads = {name: common + [random_text(rng, 30) for _ in range(40)]
                for name in ("toolA-one", "toolA-two", "toolA-three", "toolB-one")}
    return legit, dga, payloads


def small_build(seed: int = 1) -> Sets:
    legit, dga, payloads = raw_data()
    return build(legit, dga, payloads, sizes=SIZES, tunnel_files=TUNNEL_FILES, synthetic=10,
                 unseen_families=["hidden"], unseen_size=15, seed=seed)


@pytest.fixture(scope="module")
def sets() -> Sets:
    return small_build()


def test_sets_are_balanced(sets: Sets) -> None:
    assert set(sets) == set(SETS)
    for key, size in SIZES.items():
        assert Counter(row.label for row in sets[key]) == dict.fromkeys(
            ("legit", "tunnel", "dga"), size)
    assert [row.label for row in sets["test_unseen_families"]] == ["dga"] * 15
    assert [row.label for row in sets["test_unseen_tool"]] == ["tunnel"] * 10


def test_no_name_appears_twice(sets: Sets) -> None:
    texts = [model_text(row.name) for rows in sets.values() for row in rows]
    assert len(set(texts)) == len(texts)


def test_no_registered_domain_is_shared_by_legitimate_sets(sets: Sets) -> None:
    owners = [{split_name(row.name.split(".")).registered_domain.split(".")[0]
               for row in sets[key] if row.label == "legit"} for key in SIZES]
    for first, second in combinations(owners, 2):
        assert not first & second


def test_tunnels_are_split_by_capture_file(sets: Sets) -> None:
    for key, files in TUNNEL_FILES.items():
        sources = {row.source for row in sets[key] if row.label == "tunnel"}
        assert sources - {"synthetic"} == set(files)
    assert all(row.source != "synthetic" for key in SETS[1:] for row in sets[key])


def test_no_tunnel_payload_is_shared(sets: Sets) -> None:
    payloads = [{row.name.split(".")[0] for row in rows if row.label == "tunnel"}
                for rows in sets.values()]
    for first, second in combinations(payloads, 2):
        assert not first & second


def test_unseen_families_are_only_in_their_own_set(sets: Sets) -> None:
    families = {key: {row.family for row in rows if row.label == "dga"}
                for key, rows in sets.items()}
    assert families["test_unseen_families"] == {"hidden"}
    for key in SIZES:
        assert families[key] == {"known1", "known2"}


def test_tunnel_parents_are_legitimate_domains_of_the_same_set(sets: Sets) -> None:
    for key in SIZES:
        legit = {split_name(row.name.split(".")).registered_domain
                 for row in sets[key] if row.label == "legit"}
        parents = {split_name(row.name.split(".")).registered_domain
                   for row in sets[key] if row.label == "tunnel"}
        assert parents <= legit
        assert len(parents) > 3


def test_same_seed_gives_the_same_sets(sets: Sets) -> None:
    assert small_build() == sets
    assert small_build(seed=2) != sets


def test_tunnel_domain_is_removed_from_a_capture() -> None:
    path = Path(__file__).parent / "fixtures" / "mixed.pcap"
    payloads = read_tunnel_payloads(path, "tunnel.test")
    assert len(payloads) > 50
    assert not any("tunnel" in payload for payload in payloads)
    names = put_under_domains(payloads, ["example.com", "example.org"], random.Random(1))
    assert not any("tunnel.test" in name for name in names)


def test_long_names_stay_valid() -> None:
    rng = random.Random(3)
    payloads = [synthetic_payload(rng) for _ in range(300)] + [".".join(["a" * 60] * 4)]
    for name in put_under_domains(payloads, ["a-rather-long-domain-name.example.com"], rng):
        assert len(name) <= 253
        assert all(1 <= len(label) <= 63 for label in name.split("."))


def test_one_domain_cannot_fill_the_legitimate_class() -> None:
    names = [f"h{number}.bigcloud.com" for number in range(100)]
    names += [f"site{number}.com" for number in range(100)]
    result = split_legit(names, {"train": 40}, set(), random.Random(1))
    big = [name for name in result["train"] if name.endswith("bigcloud.com")]
    assert len(big) <= build_dataset.MAX_NAMES_PER_DOMAIN


def test_a_name_known_as_dga_is_never_legitimate() -> None:
    # Same text for the model with another suffix: it would have two opposite labels.
    names = ["shared.net", *(f"site{number}.com" for number in range(10))]
    result = split_legit(names, {"train": 10}, {"shared"}, random.Random(1))
    assert sorted(result["train"]) == sorted(names[1:])


def test_missing_data_is_an_error_and_not_a_small_set() -> None:
    legit, dga, payloads = raw_data()
    options = {"tunnel_files": TUNNEL_FILES, "synthetic": 10, "unseen_families": ["hidden"],
               "unseen_size": 15}
    with pytest.raises(BuildError, match="legitimate names"):
        build(legit[:20], dga, payloads, sizes=SIZES, **options)
    with pytest.raises(BuildError, match="family known1"):
        build(legit, dga | {"known1": ["a.com"]}, payloads, sizes=SIZES, **options)
    with pytest.raises(BuildError, match="tunnel names in toolA-one"):
        build(legit, dga, payloads | {"toolA-one": ["abc"]}, sizes=SIZES, **options)


def test_raw_files_are_read(tmp_path: Path) -> None:
    with zipfile.ZipFile(tmp_path / "top.zip", "w") as archive:
        archive.writestr("top-1m.csv", "1,google.com\r\n2,www.example.org\r\n")
    assert read_umbrella(tmp_path / "top.zip") == ["google.com", "www.example.org"]
    (tmp_path / "dga.csv").write_text("dga,emotet,abcdef.eu\nlegit,alexa,google.com\n",
                                      encoding="utf-8")
    assert read_dga(tmp_path / "dga.csv") == {"emotet": ["abcdef.eu"]}


def test_written_file_can_be_read_by_the_classifier(tmp_path: Path) -> None:
    rows = [Row('a,"b\xbd.com', "tunnel", "cap", "iodine"), Row("x.com", "legit", "umbrella")]
    path = tmp_path / "set.csv"
    write_rows(path, rows)
    assert read_dataset(path) == ([row.name for row in rows], ["tunnel", "legit"])
    with path.open(encoding="utf-8", newline="") as file:
        assert next(csv.reader(file)) == ["name", "label", "source", "family"]


def test_missing_raw_files_are_reported(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                        capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.argv", ["build_dataset.py", "--raw", str(tmp_path),
                                     "--output", str(tmp_path / "out")])
    assert build_dataset.main() == 1
    assert "missing raw files" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
