"""Tests for splitting names into subdomain, registered domain and public suffix."""

import subprocess
import sys

import pytest

from dnsexfil.domains import split_name
from dnsexfil.records import DomainParts


def split(name: str) -> DomainParts:
    """Split a name written with dots (for names whose labels contain no dot)."""
    return split_name(name.split(".") if name else [])


@pytest.mark.parametrize("name, subdomain, registered, suffix", [
    ("a.b.co.uk", ("a",), "b.co.uk", "co.uk"),  # last two labels would wrongly give co.uk
    ("x.y.com.tn", ("x",), "y.com.tn", "com.tn"),
    ("abc.def.tunnel.test", ("abc", "def"), "tunnel.test", "test"),  # needs extra suffix
    ("mzxw6ytboi.4a2f.attaquant.com", ("mzxw6ytboi", "4a2f"), "attaquant.com", "com"),
    ("www.example.com", ("www",), "example.com", "com"),
    ("example.com", (), "example.com", "com"),
])
def test_split(name: str, subdomain: tuple[str, ...], registered: str, suffix: str) -> None:
    assert split(name) == DomainParts(subdomain, registered, suffix)


def test_parent_is_lower_case_but_subdomain_keeps_its_spelling() -> None:
    assert split("WWW.Example.COM") == DomainParts(("WWW",), "example.com", "com")


def test_unknown_ending_uses_the_last_label_as_suffix() -> None:
    assert split("abc.def.corp") == DomainParts(("abc",), "def.corp", "corp")


@pytest.mark.parametrize("name, expected", [
    ("localhost", DomainParts((), "localhost", "")),
    ("", DomainParts((), "", "")),  # root name or empty name
    ("com", DomainParts((), "", "com")),  # only a suffix: nobody registered it
    ("co.uk", DomainParts((), "", "co.uk")),
])
def test_names_without_a_usual_parent_do_not_crash(name: str, expected: DomainParts) -> None:
    assert split(name) == expected


@pytest.mark.parametrize("label", [
    "ab/cd",  # "/" starts a path in a URL
    "ab@cd",  # "@" ends a user name in a URL
    "ab:12",  # ":" starts a port in a URL
    "ab?x",  # "?" starts the parameters in a URL
    "ab#x",  # "#" starts a fragment in a URL
    "ab\u00bd12",  # byte 0xBD read as latin-1
    "a.b",  # a dot inside a label is data, not a separator
    "",
])
def test_unusual_bytes_in_a_label_do_not_change_the_parent(label: str) -> None:
    parts = split_name([label, "tunnel", "test"])
    assert parts == DomainParts((label,), "tunnel.test", "test")


def test_splitting_makes_no_network_connection() -> None:
    # A fresh process, so tldextract loads its list here and not in an earlier test.
    # Attempts are counted rather than only blocked: tldextract would silently fall back
    # to its own copy after a failed download, and the test would not see it.
    code = "\n".join([
        "import socket",
        "attempts = []",
        "def blocked(*args, **kwargs):",
        "    attempts.append(args)",
        "    raise OSError('network blocked by the test')",
        "socket.socket.connect = blocked",
        "socket.socket.connect_ex = blocked",
        "socket.create_connection = blocked",
        "socket.getaddrinfo = blocked",
        "from dnsexfil.domains import split_name",
        "print(split_name(['a', 'b', 'co', 'uk']).registered_domain)",
        "print('attempts', len(attempts))",
    ])
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                            encoding="utf-8", check=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split("\n")[:2] == ["b.co.uk", "attempts 0"]
