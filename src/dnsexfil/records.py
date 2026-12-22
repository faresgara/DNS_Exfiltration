"""Data classes shared by all modules."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class DnsEvent:
    """One DNS message (query or response) seen on the network.

    ``labels`` is the source of truth for the name: a label may itself contain a dot, so
    ``name`` (labels joined by dots) cannot always be split back. Labels are raw bytes decoded
    as latin-1, so every byte becomes exactly one character and nothing is escaped.
    """

    timestamp: float  # packet time, seconds since 1970-01-01 UTC (never the computer's clock)
    machine: str  # source IP of a query, destination IP of a response
    is_response: bool
    name: str  # original spelling, upper case kept
    labels: tuple[str, ...]  # without the empty root label
    qtype: str  # record type, e.g. "A", "TXT", "NULL", or "TYPE65399" when unknown
    rcode: str | None  # e.g. "NOERROR", "NXDOMAIN"; None for a query
    size: int  # size of the DNS message in bytes
    transport: str  # "udp" or "tcp"

    @property
    def name_lower(self) -> str:
        """Lower-case name, used for grouping: DNS names are case-insensitive."""
        return self.name.lower()


@dataclass(slots=True)
class DecodeStats:
    """Counters filled while decoding a packet source."""

    packets: int = 0  # every packet read
    queries: int = 0
    responses: int = 0
    skipped: int = 0  # DNS port, but malformed or incomplete message
    ignored: int = 0  # not DNS at all, or a TCP segment without data
