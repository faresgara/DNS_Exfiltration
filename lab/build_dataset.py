"""Build the labelled dataset (Phase 8) from the public files in data/raw. Offline: only files.

Sources: Cisco Umbrella (legit), chrmor/DGA_domains_dataset (dga), GraphTunnel (tunnel).

Three rules prevent data leakage, i.e. a model tested on what it has already seen:
- tunnel names are split by capture file;
- legitimate names are split by registered domain, whatever the suffix (google.com, google.fr);
- no two sets share a name as the model sees it (lower case, without the public suffix).
"""

import argparse
import csv
import io
import random
import sys
import zipfile
from collections import Counter, defaultdict
from collections.abc import Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from dnsexfil.capture import read_pcap
from dnsexfil.classifier import model_text
from dnsexfil.decoder import decode_stream
from dnsexfil.domains import split_name
from dnsexfil.records import DecodeStats

SEED = 42
COLUMNS = ("name", "label", "source", "family")

UMBRELLA = Path("umbrella/top-1m.csv.zip")
DGA = Path("dga/dga_domains_full.csv")
CAPTURES = Path("graphtunnel")

# Every tunnel of GraphTunnel ends with this. "www" goes too: it is always there, just before
# the domain, so the model would learn it as a sign of tunnel.
GRAPHTUNNEL_ZONE = "www.ggy666.tk"

# Set -> capture file -> number of names taken from it.
TUNNEL_FILES = {
    "train": {"iodine-txt": 4000, "iodine-private": 4000, "dnscat2-txt": 8000},
    "validation": {"iodine-cname": 2500, "dnscat2-cname": 2500},
    "test": {"iodine-NULL": 2500, "dnscat2-mx": 2500},
    "test_unseen_tool": {"dns2tcp-txt": 5000},
}
SYNTHETIC_TUNNELS = 4000  # training only
CLASS_SIZES = {"train": 20_000, "validation": 5_000, "test": 5_000}

# Never seen in training. Chosen before any result; suppobox glues dictionary words together,
# which is the known weak point of character n-grams.
UNSEEN_FAMILIES = ("suppobox", "necurs", "qadars", "ramdo", "padcrypt")
UNSEEN_FAMILY_SIZE = 1000

MAX_NAMES_PER_DOMAIN = 10  # a few cloud providers have thousands of names in the list
BASE32 = "abcdefghijklmnopqrstuvwxyz234567"


@dataclass(frozen=True, slots=True)
class Row:
    """One line of the dataset."""

    name: str
    label: str
    source: str
    family: str = ""


class BuildError(Exception):
    """A problem with the raw files. The message is shown to the user as is."""


# --- Reading the raw files ----------------------------------------------------------------


def read_umbrella(path: Path) -> list[str]:
    """The names of the Umbrella list, most popular first."""
    with zipfile.ZipFile(path) as archive, archive.open("top-1m.csv") as file:
        return [row[1] for row in csv.reader(io.TextIOWrapper(file, encoding="utf-8"))]


def read_dga(path: Path) -> dict[str, list[str]]:
    """The DGA names of each malware family. The file's legitimate names are not used."""
    families = defaultdict(list)
    with path.open(encoding="utf-8", newline="") as file:
        for kind, family, name in csv.reader(file):
            if kind == "dga":
                families[family].append(name)
    return dict(families)


def read_tunnel_payloads(path: Path, zone: str = GRAPHTUNNEL_ZONE) -> list[str]:
    """The distinct tunnel names queried in a capture, without the tunnel's own domain."""
    ending = "." + zone
    payloads = {event.name_lower.removesuffix(ending)
                for event in decode_stream(read_pcap(path), DecodeStats())
                if not event.is_response and event.name_lower.endswith(ending)}
    return sorted(payloads)


# --- Building each class ------------------------------------------------------------------


def split_legit(names: Iterable[str], sizes: dict[str, int], excluded: set[str],
                rng: random.Random) -> dict[str, list[str]]:
    """Share legitimate names between the sets: a registered domain goes to one set only."""
    names = list(names)
    rng.shuffle(names)
    total = sum(sizes.values())
    set_of_domain: dict[str, str] = {}
    per_domain: Counter[str] = Counter()
    seen: set[str] = set()
    result: dict[str, list[str]] = {name: [] for name in sizes}
    for name in names:
        if all(len(result[key]) == size for key, size in sizes.items()):
            break
        parts = split_name(name.split("."))
        text = model_text(name)
        if not parts.registered_domain or text in excluded or text in seen:
            continue
        owner = parts.registered_domain.split(".")[0]  # "google" for google.com and google.fr
        if owner not in set_of_domain:
            [set_of_domain[owner]] = rng.choices(
                list(sizes), [size / total for size in sizes.values()])
        target = result[set_of_domain[owner]]
        if per_domain[owner] < MAX_NAMES_PER_DOMAIN and len(target) < sizes[set_of_domain[owner]]:
            per_domain[owner] += 1
            seen.add(text)
            target.append(name)
    for key, size in sizes.items():
        if len(result[key]) < size:
            raise BuildError(f"Not enough legitimate names for {key}: {len(result[key])}/{size}")
    return result


def split_dga(families: dict[str, list[str]], sizes: dict[str, int], unseen: Iterable[str],
              unseen_size: int, rng: random.Random) -> dict[str, list[Row]]:
    """Known families share their names between the sets; unseen families get their own set."""
    unseen = set(unseen)
    known = sorted(set(families) - unseen)
    result: dict[str, list[Row]] = {key: [] for key in (*sizes, "test_unseen_families")}
    seen: set[str] = set()

    def take(family: str, wanted: dict[str, int]) -> None:
        names = sorted(families[family])
        rng.shuffle(names)
        source = iter(names)
        for key, count in wanted.items():
            while count:
                name = next(source, None)
                if name is None:
                    raise BuildError(f"Not enough DGA names in family {family}")
                text = model_text(name)
                if text and text not in seen:
                    seen.add(text)
                    result[key].append(Row(name, "dga", "chrmor", family))
                    count -= 1

    for family in known:
        take(family, {key: size // len(known) for key, size in sizes.items()})
    for family in sorted(unseen):
        take(family, {"test_unseen_families": unseen_size})
    return result


def synthetic_payload(rng: random.Random) -> str:
    """Random data written in hexadecimal or base32, cut into labels: a generic tunnel name."""
    alphabet = rng.choice(["0123456789abcdef", BASE32])
    text = "".join(rng.choices(alphabet, k=rng.randint(16, 180)))
    label_length = rng.randint(30, 63)
    return ".".join(text[i:i + label_length] for i in range(0, len(text), label_length))


def put_under_domains(payloads: Iterable[str], domains: list[str],
                      rng: random.Random) -> list[str]:
    """Complete tunnel names with ordinary parent domains, taken from the legitimate names of
    the same set. The parent then says nothing about the class: only the payload does."""
    names = []
    for payload in payloads:
        # A DNS name cannot exceed 253 characters: long payloads keep their beginning.
        domain = rng.choice(domains)
        names.append(f"{payload[:252 - len(domain)].rstrip('.')}.{domain}")
    return names


def registered_domains(names: Iterable[str]) -> list[str]:
    """The distinct registered domains of the names, sorted."""
    return sorted({split_name(name.split(".")).registered_domain for name in names})


def build_tunnels(payloads: dict[str, list[str]], wanted: dict[str, int], synthetic: int,
                  domains: list[str], used: set[str], rng: random.Random) -> list[Row]:
    """Tunnel rows of one set. ``used`` holds the payloads of the other sets."""
    rows = []
    for capture, count in wanted.items():
        available = [text for text in payloads[capture] if text not in used]
        if len(available) < count:
            raise BuildError(f"Not enough tunnel names in {capture}: {len(available)}/{count}")
        chosen = rng.sample(available, count)
        used.update(chosen)
        tool = capture.split("-")[0]
        rows += [Row(name, "tunnel", capture, tool)
                 for name in put_under_domains(chosen, domains, rng)]
    fake = [synthetic_payload(rng) for _ in range(synthetic)]
    return rows + [Row(name, "tunnel", "synthetic", "synthetic")
                   for name in put_under_domains(fake, domains, rng)]


def build(legit: Iterable[str], dga: dict[str, list[str]], payloads: dict[str, list[str]],
          sizes: dict[str, int] = CLASS_SIZES,
          tunnel_files: dict[str, dict[str, int]] = TUNNEL_FILES,
          synthetic: int = SYNTHETIC_TUNNELS, unseen_families: Iterable[str] = UNSEEN_FAMILIES,
          unseen_size: int = UNSEEN_FAMILY_SIZE, seed: int = SEED) -> dict[str, list[Row]]:
    """All the sets, shuffled. The same inputs always give the same result."""
    rng = random.Random(seed)
    sets = split_dga(dga, sizes, unseen_families, unseen_size, rng)
    dga_texts = {model_text(row.name) for rows in sets.values() for row in rows}
    legit_sets = split_legit(legit, sizes, dga_texts, rng)
    used: set[str] = set()
    for key, wanted in tunnel_files.items():
        # The unseen tool is part of the tests: it uses the parent domains of the test set.
        domains = registered_domains(legit_sets.get(key, legit_sets["test"]))
        sets.setdefault(key, []).extend(build_tunnels(
            payloads, wanted, synthetic if key == "train" else 0, domains, used, rng))
    for key, names in legit_sets.items():
        sets[key] += [Row(name, "legit", "umbrella") for name in names]
    for rows in sets.values():
        rng.shuffle(rows)
    return sets


# --- Command ------------------------------------------------------------------------------


def write_rows(path: Path, rows: Iterable[Row]) -> None:
    """Write one set as CSV."""
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(COLUMNS)
        writer.writerows((row.name, row.label, row.source, row.family) for row in rows)


def summary(sets: dict[str, list[Row]]) -> Iterator[str]:
    """One line per set and class."""
    for key, rows in sets.items():
        counts = Counter(row.label for row in rows)
        yield f"{key + '.csv':<26} {len(rows):>6} names  " + "  ".join(
            f"{label} {count}" for label, count in sorted(counts.items()))


def main() -> int:
    """Read data/raw, write data/processed."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--raw", type=Path, default=Path("data/raw"))
    parser.add_argument("--output", type=Path, default=Path("data/processed"))
    args = parser.parse_args()

    captures = {name: args.raw / CAPTURES / f"{name}.pcap"
                for wanted in TUNNEL_FILES.values() for name in wanted}
    needed = [args.raw / UMBRELLA, args.raw / DGA, *captures.values()]
    missing = [str(path) for path in needed if not path.is_file()]
    if missing:
        print(f"error: missing raw files: {', '.join(missing)}", file=sys.stderr)
        return 1
    # Decoding is the slow part, and the captures are independent.
    with ProcessPoolExecutor(max_workers=4) as pool:
        payloads = dict(zip(captures, pool.map(read_tunnel_payloads, captures.values())))
    try:
        sets = build(read_umbrella(args.raw / UMBRELLA), read_dga(args.raw / DGA), payloads)
    except BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    args.output.mkdir(parents=True, exist_ok=True)
    for key, rows in sets.items():
        write_rows(args.output / f"{key}.csv", rows)
    print("\n".join(summary(sets)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
