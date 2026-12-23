"""Tests for the per-query indicators."""

import math
from pathlib import Path

import pytest

from dnsexfil.capture import read_pcap
from dnsexfil.decoder import decode_stream
from dnsexfil.features import digit_ratio, query_features, shannon_entropy
from dnsexfil.records import DecodeStats, DnsEvent, QueryFeatures
from lab.generate_pcaps import DGA_HOST, NORMAL_HOST, TUNNEL_HOST, CaptureSummary

Generated = tuple[Path, dict[str, CaptureSummary]]


def event(*labels: str, qtype: str = "A") -> DnsEvent:
    """A query event for the given labels."""
    return DnsEvent(timestamp=0.0, machine="192.168.56.10", is_response=False,
                    name=".".join(labels), labels=labels, qtype=qtype, rcode=None,
                    size=0, transport="udp")


# --- Entropy and digit ratio --------------------------------------------------------------


@pytest.mark.parametrize("text, expected", [
    ("aaaa", 0.0),  # one symbol: nothing to guess
    ("aabb", 1.0),  # two symbols, half each: one yes/no question
    ("abcd", 2.0),  # four symbols, a quarter each: two questions
    ("", 0.0),
    ("google", 1.918),  # g g o o l e
    ("mzxw6ytboi4a2f", 3.807),  # 14 different characters: log2(14)
])
def test_shannon_entropy(text: str, expected: float) -> None:
    assert shannon_entropy(text) == pytest.approx(expected, abs=1e-3)


def test_entropy_is_never_negative_zero() -> None:
    assert math.copysign(1.0, shannon_entropy("aaaa")) == 1.0
    assert isinstance(shannon_entropy(""), float)


def test_entropy_counts_upper_and_lower_case_as_different_symbols() -> None:
    assert shannon_entropy("AaAa") == pytest.approx(1.0)


@pytest.mark.parametrize("text, expected", [
    ("mzxw6ytboi4a2f", 3 / 14),
    ("", 0.0),
    ("www", 0.0),
    ("123", 1.0),
    ("ab\u00b2\u00b3", 0.0),  # "²" and "³" are bytes 0xB2 and 0xB3, not digits
])
def test_digit_ratio(text: str, expected: float) -> None:
    assert digit_ratio(text) == pytest.approx(expected)


# --- Indicators of a whole name -----------------------------------------------------------


def test_example_from_the_cahier_des_charges() -> None:
    features = query_features(event("mzxw6ytboi", "4a2f", "attaquant", "com", qtype="TXT"))
    assert features.total_length == 29
    assert features.longest_label == 10
    assert features.label_count == 4
    assert features.entropy == pytest.approx(3.807, abs=1e-3)
    assert features.digit_ratio == pytest.approx(0.214, abs=1e-3)  # 3 of 14
    assert features.qtype == "TXT"
    assert features.registered_domain == "attaquant.com"
    assert features.subdomain == "mzxw6ytboi.4a2f"
    assert features.subdomain_length == 14  # dots ignored


def test_name_without_subdomain_has_zero_subdomain_indicators() -> None:
    features = query_features(event("xkqjzpwe", "net"))  # a DGA name: random, no subdomain
    assert features.registered_domain == "xkqjzpwe.net"
    assert (features.subdomain, features.subdomain_length) == ("", 0)
    assert (features.entropy, features.digit_ratio) == (0.0, 0.0)


@pytest.mark.parametrize("labels", [("localhost",), (), ("com",)])
def test_unusual_names_do_not_crash(labels: tuple[str, ...]) -> None:
    features = query_features(event(*labels))
    assert features.entropy == 0.0
    assert features.subdomain_length == 0


def test_root_name_has_zero_length() -> None:
    features = query_features(event())
    assert (features.total_length, features.longest_label, features.label_count) == (0, 0, 0)


def test_non_ascii_byte_is_one_character_and_not_a_digit() -> None:
    features = query_features(event("ab\u00bd12", "tunnel", "test", qtype="NULL"))
    assert features.subdomain_length == 5
    assert features.digit_ratio == pytest.approx(2 / 5)


def test_dot_inside_a_label_is_counted_as_data() -> None:
    # "abc.defgh" is ONE label of 9 characters: its dot is data, not a separator.
    features = query_features(event("abc.defgh", "tunnel", "test"))
    assert features.label_count == 3
    assert features.longest_label == 9
    assert features.subdomain_length == 9


# --- On the generated captures ------------------------------------------------------------


def features_by_machine(path: Path) -> dict[str, list[QueryFeatures]]:
    """Per-query indicators of every query in a capture, grouped by machine."""
    result: dict[str, list[QueryFeatures]] = {}
    for dns_event in decode_stream(read_pcap(path), DecodeStats()):
        if not dns_event.is_response:
            result.setdefault(dns_event.machine, []).append(query_features(dns_event))
    return result


def test_generated_capture_separates_the_three_behaviours(generated: Generated) -> None:
    folder, _ = generated
    by_machine = features_by_machine(folder / "mixed.pcap")
    normal, tunnel, dga = by_machine[NORMAL_HOST], by_machine[TUNNEL_HOST], by_machine[DGA_HOST]

    assert {f.registered_domain for f in tunnel} == {"tunnel.test"}
    assert min(f.entropy for f in tunnel) > max(f.entropy for f in normal)
    assert min(f.subdomain_length for f in tunnel) > max(f.subdomain_length for f in normal)
    # A DGA's random part is the registered domain itself, not a subdomain, so per-query
    # subdomain indicators do not see it: machine-level analysis is needed (Phase 3).
    assert all(f.subdomain_length == 0 for f in dga)
    assert len({f.registered_domain for f in dga}) == len(dga)
