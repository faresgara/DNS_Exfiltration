"""Tests for time windows and the group-level and machine-level indicators."""

import time
from pathlib import Path

import pytest

from dnsexfil.capture import read_pcap
from dnsexfil.decoder import decode_stream
from dnsexfil.features import WindowAggregator, per_minute, share, window_start
from dnsexfil.records import DecodeStats, DnsEvent, GroupStats, MachineStats, WindowResult
from lab.generate_pcaps import (DGA_HOST, DURATION, NORMAL_HOST, START_TIME, TUNNEL_HOST,
                                CaptureSummary)

Generated = tuple[Path, dict[str, CaptureSummary]]

HOST_A = "192.168.56.10"
HOST_B = "192.168.56.20"


def query(time_s: float, name: str, qtype: str = "A", machine: str = HOST_A) -> DnsEvent:
    """A hand-written query event."""
    labels = tuple(name.split(".")) if name else ()
    return DnsEvent(timestamp=time_s, machine=machine, is_response=False, name=name,
                    labels=labels, qtype=qtype, rcode=None, size=0, transport="udp")


def response(time_s: float, name: str, rcode: str = "NOERROR",
             machine: str = HOST_A) -> DnsEvent:
    """A hand-written response event (``machine`` is the one that receives it)."""
    labels = tuple(name.split(".")) if name else ()
    return DnsEvent(timestamp=time_s, machine=machine, is_response=True, name=name,
                    labels=labels, qtype="A", rcode=rcode, size=0, transport="udp")


def windows_of(events: list[DnsEvent], window_seconds: float = 60.0) -> list[WindowResult]:
    """Run events through an aggregator and return every window, the last one included."""
    aggregator = WindowAggregator(window_seconds)
    results = [window for event in events for window in aggregator.add(event)]
    return results + aggregator.flush()


def group(window: WindowResult, machine: str, domain: str) -> GroupStats:
    [found] = [g for g in window.groups if (g.machine, g.registered_domain) == (machine, domain)]
    return found


def machine_stats(window: WindowResult, machine: str) -> MachineStats:
    [found] = [m for m in window.machines if m.machine == machine]
    return found


# --- Small calculations -------------------------------------------------------------------


@pytest.mark.parametrize("timestamp, expected", [
    (0.0, 0.0),
    (59.9, 0.0),
    (60.0, 60.0),  # the boundary belongs to the next window
    (1768471259.9, 1768471200.0),  # 2026-01-15 10:00:59.9 UTC
    (1768471260.0, 1768471260.0),  # 2026-01-15 10:01:00.0 UTC
])
def test_window_start(timestamp: float, expected: float) -> None:
    assert window_start(timestamp, 60.0) == expected


def test_share_of_nothing_is_zero() -> None:
    assert share(0, 0) == 0.0
    assert share(1, 4) == 0.25


def test_per_minute_scales_with_the_window_length() -> None:
    assert per_minute(30, 60.0) == 30.0
    assert per_minute(30, 30.0) == 60.0


def test_window_length_must_be_positive() -> None:
    for bad in (0, -60):
        with pytest.raises(ValueError, match="positive"):
            WindowAggregator(bad)


# --- Windows ------------------------------------------------------------------------------


def test_events_at_59_9_and_60_0_fall_in_two_windows() -> None:
    first, second = windows_of([query(59.9, "a.example.com"), query(60.0, "b.example.com")])
    assert (first.start, first.end) == (0.0, 60.0)
    assert (second.start, second.end) == (60.0, 120.0)
    assert group(first, HOST_A, "example.com").names == ("a.example.com",)
    assert group(second, HOST_A, "example.com").names == ("b.example.com",)


def test_window_length_is_configurable() -> None:
    results = windows_of([query(0, "a.example.com"), query(29, "b.example.com"),
                          query(31, "c.example.com")], window_seconds=30.0)
    assert [w.start for w in results] == [0.0, 30.0]
    assert group(results[0], HOST_A, "example.com").queries_per_minute == 4.0  # 2 in 30 s


def test_response_counts_in_the_window_of_its_own_timestamp() -> None:
    first, second = windows_of([query(59.99, "x.example.com"),
                                response(60.01, "x.example.com", "NXDOMAIN")])
    assert machine_stats(first, HOST_A).responses == 0
    assert machine_stats(second, HOST_A).nxdomain_responses == 1


def test_late_event_is_counted_and_skipped() -> None:
    aggregator = WindowAggregator(60.0)
    assert aggregator.add(query(70, "a.example.com")) == []
    assert aggregator.add(query(10, "b.example.com")) == []  # its window is already gone
    [window] = aggregator.flush()
    assert aggregator.late_events == 1
    assert group(window, HOST_A, "example.com").queries == 1


def test_no_event_gives_no_window() -> None:
    assert WindowAggregator(60.0).flush() == []


# --- Group level --------------------------------------------------------------------------


def test_group_indicators_on_hand_written_events() -> None:
    # Subdomains "aaaa", "ab", "abcd": entropies 0, 1 and 2; lengths 4, 2 and 4.
    [window] = windows_of([
        query(1, "aaaa.example.com", "TXT"),
        query(2, "ab.example.com", "A"),
        query(3, "abcd.example.com", "NULL"),
    ])
    stats = group(window, HOST_A, "example.com")
    assert stats.queries == 3
    assert stats.queries_per_minute == 3.0
    assert stats.unique_subdomains == 3
    assert stats.txt_null_share == pytest.approx(2 / 3)
    assert stats.mean_entropy == pytest.approx(1.0)  # (0 + 1 + 2) / 3
    assert stats.mean_subdomain_length == pytest.approx(10 / 3)  # (4 + 2 + 4) / 3


def test_repeated_queries_count_in_the_means_but_once_as_subdomain() -> None:
    [window] = windows_of([query(1, "ab.example.com"), query(2, "ab.example.com"),
                           query(3, "example.com")])
    stats = group(window, HOST_A, "example.com")
    assert stats.queries == 3
    assert stats.unique_subdomains == 1  # "ab"; the bare example.com has no subdomain
    assert stats.mean_entropy == pytest.approx(2 / 3)  # (1 + 1 + 0) / 3
    assert stats.names == ("ab.example.com", "example.com")


def test_unique_subdomains_ignore_case() -> None:
    [window] = windows_of([query(1, "WWW.example.com"), query(2, "www.Example.COM")])
    stats = group(window, HOST_A, "example.com")
    assert stats.unique_subdomains == 1
    assert stats.names == ("www.example.com",)


def test_two_machines_querying_the_same_domain_are_never_mixed() -> None:
    [window] = windows_of([query(1, "a.example.com", machine=HOST_A),
                           query(2, "b.example.com", machine=HOST_B),
                           query(3, "c.example.com", machine=HOST_B)])
    assert group(window, HOST_A, "example.com").queries == 1
    assert group(window, HOST_B, "example.com").queries == 2
    assert group(window, HOST_B, "example.com").unique_subdomains == 2


def test_name_without_parent_goes_to_the_empty_group() -> None:
    [window] = windows_of([query(1, ""), query(2, "com")])  # root name, bare suffix
    assert group(window, HOST_A, "").queries == 2


# --- Machine level ------------------------------------------------------------------------


def test_machine_indicators_on_hand_written_events() -> None:
    [window] = windows_of([
        response(1, "a.com", "NXDOMAIN"),
        response(2, "b.com", "NXDOMAIN"),
        response(3, "www.b.com", "NXDOMAIN"),  # same parent as b.com
        response(4, "example.com", "NOERROR"),
    ])
    stats = machine_stats(window, HOST_A)
    assert stats.responses == 4
    assert stats.nxdomain_responses == 3
    assert stats.nxdomain_rate == 0.75
    assert stats.nxdomain_domains == 2  # a.com and b.com
    assert stats.nxdomain_names == ("a.com", "b.com", "www.b.com")


def test_window_without_any_response_has_nxdomain_rate_zero() -> None:
    [window] = windows_of([query(1, "a.example.com"), query(2, "b.example.com")])
    stats = machine_stats(window, HOST_A)
    assert (stats.responses, stats.nxdomain_rate, stats.nxdomain_domains) == (0, 0.0, 0)


def test_dga_is_seen_at_machine_level_only() -> None:
    names = [f"{word}.com" for word in ("qwxzkj", "plmnbv", "zxcvbq", "hjkqwe")]
    events = []
    for second, name in enumerate(names):
        events += [query(second, name), response(second + 0.01, name, "NXDOMAIN")]
    [window] = windows_of(events)
    # Each group holds one query: nothing unusual at group level...
    assert all(g.queries == 1 and g.unique_subdomains == 0 for g in window.groups)
    # ...but the machine received NXDOMAIN for every one of four different domains.
    stats = machine_stats(window, HOST_A)
    assert (stats.nxdomain_rate, stats.nxdomain_domains) == (1.0, 4)


# --- Generated captures -------------------------------------------------------------------


def windows_of_file(path: Path) -> list[WindowResult]:
    return windows_of(list(decode_stream(read_pcap(path), DecodeStats())))


def test_old_capture_uses_packet_time_not_the_computer_clock(
        generated: Generated, monkeypatch: pytest.MonkeyPatch) -> None:
    folder, _ = generated
    # Pretend the computer clock says 2040: the windows must not change.
    monkeypatch.setattr(time, "time", lambda: 2_208_988_800.0)
    starts = [w.start for w in windows_of_file(folder / "normal.pcap")]
    # Traffic starts at 2026-01-15 10:00:00 UTC; a late response may open one more window.
    assert starts[:3] == [START_TIME, START_TIME + 60, START_TIME + 120]
    assert all(start < START_TIME + DURATION + 60 for start in starts)


def test_mixed_capture_shows_the_three_behaviours(generated: Generated) -> None:
    folder, _ = generated
    full_windows = [w for w in windows_of_file(folder / "mixed.pcap")
                    if START_TIME <= w.start < START_TIME + DURATION]
    assert len(full_windows) == 3
    for window in full_windows:
        # Tunnel: one parent, many unique subdomains, only TXT and NULL.
        tunnel_groups = [g for g in window.groups if g.machine == TUNNEL_HOST]
        assert [g.registered_domain for g in tunnel_groups] == ["tunnel.test"]
        assert tunnel_groups[0].unique_subdomains >= 150
        assert tunnel_groups[0].txt_null_share == 1.0
        # DGA: high NXDOMAIN rate over many different domains.
        dga = machine_stats(window, DGA_HOST)
        assert dga.nxdomain_rate >= 0.75
        assert dga.nxdomain_domains >= 50
        # Normal: neither.
        normal_groups = [g for g in window.groups if g.machine == NORMAL_HOST]
        assert max(g.unique_subdomains for g in normal_groups) < 10
        assert machine_stats(window, NORMAL_HOST).nxdomain_rate == 0.0
