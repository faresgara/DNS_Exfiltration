"""Indicators per query (BF3) and per machine over time windows (BF4).

Entropy, digit ratio and subdomain length are measured on the subdomain only: the registered
domain is the same for every query of a tunnel, while the hidden data lives in the subdomain.

Two levels of analysis per window:
- group level, (machine, registered domain): a tunnel uses ONE parent with many subdomains;
- machine level, all domains together: a DGA uses a DIFFERENT parent for every name, so each
  of its groups holds a single query and looks harmless on its own.
"""

import logging
import math
from collections import Counter
from dataclasses import dataclass, field

from dnsexfil.domains import split_name
from dnsexfil.records import (DnsEvent, GroupStats, MachineStats, QueryFeatures,
                              WindowResult)

logger = logging.getLogger(__name__)

TUNNEL_TYPES = frozenset({"TXT", "NULL"})
NXDOMAIN = "NXDOMAIN"

# Live mode: a packet captured just before the end of a window reaches the analysis slightly
# later, so the window stays open a little longer. Must stay far below the 10 s alert limit.
CLOCK_GRACE_SECONDS = 2.0

# str.isdigit() is also true for "²", "³" and "¹" (bytes 0xB2, 0xB3, 0xB9 read as latin-1),
# which would count random bytes as digits. Only 0-9 are digits here.
_DIGITS = frozenset("0123456789")


def shannon_entropy(text: str) -> float:
    """Shannon entropy in bits per character: how unpredictable the characters are.

    "aaaa" gives 0, "aabb" gives 1, "abcd" gives 2, and an empty text gives 0.
    """
    if not text:
        return 0.0
    total = len(text)
    # p * log2(1/p) rather than -p * log2(p): same value, but never the float -0.0.
    return sum(count / total * math.log2(total / count) for count in Counter(text).values())


def digit_ratio(text: str) -> float:
    """Share of the characters 0-9 in the text (0 for an empty text)."""
    if not text:
        return 0.0
    return sum(char in _DIGITS for char in text) / len(text)


def query_features(event: DnsEvent) -> QueryFeatures:
    """Measure the per-query indicators of a DNS event's name."""
    parts = split_name(event.labels)
    # The dots between labels are ignored: they are separators, not data. The original
    # spelling is kept, because some tunnels use upper and lower case as different symbols.
    subdomain_text = "".join(parts.subdomain)
    return QueryFeatures(
        registered_domain=parts.registered_domain,
        subdomain=".".join(parts.subdomain),
        total_length=len(event.name),
        longest_label=max((len(label) for label in event.labels), default=0),
        label_count=len(event.labels),
        qtype=event.qtype,
        subdomain_length=len(subdomain_text),
        entropy=shannon_entropy(subdomain_text),
        digit_ratio=digit_ratio(subdomain_text),
    )


# --- Small calculations -------------------------------------------------------------------


def window_start(timestamp: float, window_seconds: float) -> float:
    """Start of the window holding ``timestamp``: windows are aligned on the clock.

    With 60 s windows, 10:00:59.9 belongs to the window starting at 10:00:00 and 10:01:00.0 to
    the next one. Aligned windows are the same in live and PCAP mode, and easy to read.
    """
    return math.floor(timestamp / window_seconds) * window_seconds


def share(part: int, total: int) -> float:
    """part / total, or 0 when total is 0 (a window without any response, for example)."""
    return part / total if total else 0.0


def per_minute(count: int, window_seconds: float) -> float:
    """Rate per minute of ``count`` events seen in a window of ``window_seconds``."""
    return count * 60.0 / window_seconds


# --- Accumulating one window --------------------------------------------------------------


@dataclass
class _GroupTally:
    """Running totals of one (machine, registered domain) group: sums, not lists, so memory
    stays small however many queries a tunnel sends."""

    queries: int = 0
    tunnel_type_queries: int = 0
    entropy_sum: float = 0.0
    subdomain_length_sum: int = 0
    subdomains: set[str] = field(default_factory=set)
    names: set[str] = field(default_factory=set)


@dataclass
class _MachineTally:
    """Running totals of one machine."""

    responses: int = 0
    nxdomain_responses: int = 0
    nxdomain_domains: set[str] = field(default_factory=set)
    nxdomain_names: set[str] = field(default_factory=set)


class _OpenWindow:
    """The window currently being filled."""

    def __init__(self, start: float) -> None:
        self.start = start
        self.groups: dict[tuple[str, str], _GroupTally] = {}
        self.machines: dict[str, _MachineTally] = {}

    def add(self, event: DnsEvent) -> None:
        """Count one event: queries feed the groups, responses feed the machines."""
        # Every machine seen in the window gets machine-level stats, even without responses.
        machine = self.machines.setdefault(event.machine, _MachineTally())
        if event.is_response:
            machine.responses += 1
            if event.rcode == NXDOMAIN:
                machine.nxdomain_responses += 1
                machine.nxdomain_domains.add(split_name(event.labels).registered_domain)
                machine.nxdomain_names.add(event.name_lower)
            return

        features = query_features(event)
        group = self.groups.setdefault((event.machine, features.registered_domain),
                                       _GroupTally())
        group.queries += 1
        if features.qtype in TUNNEL_TYPES:
            group.tunnel_type_queries += 1
        group.entropy_sum += features.entropy
        group.subdomain_length_sum += features.subdomain_length
        if features.subdomain:
            # Case ignored: a resolver that randomises case must not create "new" subdomains.
            group.subdomains.add(features.subdomain.lower())
        group.names.add(event.name_lower)

    def result(self, window_seconds: float) -> WindowResult:
        """Turn the running totals into the window's indicators."""
        groups = tuple(
            GroupStats(
                machine=machine,
                registered_domain=domain,
                queries=tally.queries,
                queries_per_minute=per_minute(tally.queries, window_seconds),
                unique_subdomains=len(tally.subdomains),
                txt_null_share=share(tally.tunnel_type_queries, tally.queries),
                mean_entropy=tally.entropy_sum / tally.queries,
                mean_subdomain_length=tally.subdomain_length_sum / tally.queries,
                names=tuple(sorted(tally.names)),
            )
            for (machine, domain), tally in sorted(self.groups.items())
        )
        machines = tuple(
            MachineStats(
                machine=machine,
                responses=tally.responses,
                nxdomain_responses=tally.nxdomain_responses,
                nxdomain_rate=share(tally.nxdomain_responses, tally.responses),
                nxdomain_domains=len(tally.nxdomain_domains),
                nxdomain_names=tuple(sorted(tally.nxdomain_names)),
            )
            for machine, tally in sorted(self.machines.items())
        )
        return WindowResult(start=self.start, end=self.start + window_seconds,
                            groups=groups, machines=machines)


class WindowAggregator:
    """Cut a stream of DNS events into fixed windows and measure each window when it closes.

    Like a till closed every minute: an event goes into the window of ITS timestamp (packet
    time, never the computer's clock); when an event of a later window arrives, the current
    window is closed and its result returned. Only one window is open at a time, so memory
    does not grow with the length of the capture.

    Live mode also calls ``close_ended`` with the clock, for when no later packet arrives.
    """

    def __init__(self, window_seconds: float) -> None:
        """``window_seconds`` comes from config/rules.yaml."""
        if not window_seconds > 0:
            raise ValueError(f"window length must be positive, got {window_seconds}")
        self.window_seconds = window_seconds
        self.late_events = 0
        self._current: _OpenWindow | None = None
        self._last_closed_start = -math.inf

    def add(self, event: DnsEvent) -> list[WindowResult]:
        """Add one event. Returns the windows this event closed (usually none)."""
        start = window_start(event.timestamp, self.window_seconds)
        already_closed = start <= self._last_closed_start
        if already_closed or (self._current is not None and start < self._current.start):
            # Rare: captures are in time order. A closed window is never opened again, or the
            # same minute would be judged twice.
            self.late_events += 1
            logger.debug("Skipped late event at %.6f from %s", event.timestamp, event.machine)
            return []
        closed: list[WindowResult] = []
        if self._current is not None and start > self._current.start:
            closed = self.flush()
        if self._current is None:
            self._current = _OpenWindow(start)
        self._current.add(event)
        return closed

    def close_ended(self, now: float) -> list[WindowResult]:
        """Live mode: close the open window if the clock says it is over (plus the grace)."""
        if self._current is None:
            return []
        if now < self._current.start + self.window_seconds + CLOCK_GRACE_SECONDS:
            return []
        return self.flush()

    def flush(self) -> list[WindowResult]:
        """Close the open window, whatever the time (at the end of the capture)."""
        if self._current is None:
            return []
        result = self._current.result(self.window_seconds)
        self._last_closed_start = self._current.start
        self._current = None
        return [result]
