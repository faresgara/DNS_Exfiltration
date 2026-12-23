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


@dataclass(frozen=True, slots=True)
class DomainParts:
    """A name cut in three, read from the right: ``a`` + ``b.co.uk`` (``co.uk`` is the suffix).

    ``subdomain`` keeps the original labels; ``registered_domain`` and ``suffix`` are lower
    case, so that ``Example.COM`` and ``example.com`` fall in the same group.
    """

    subdomain: tuple[str, ...]  # labels left of the registered domain; () when there are none
    registered_domain: str  # what someone registered, e.g. "b.co.uk"; "" when there is none
    suffix: str  # public suffix, e.g. "co.uk"; "" when there is none


@dataclass(frozen=True, slots=True)
class QueryFeatures:
    """Indicators measured on one DNS name (BF3). They describe the name; they do not judge."""

    registered_domain: str
    subdomain: str  # original spelling, labels joined by dots; "" when there is none
    total_length: int  # characters of the whole name, dots included
    longest_label: int
    label_count: int
    qtype: str
    # The three subdomain indicators ignore the dots BETWEEN labels. A dot inside a label is
    # data sent by the client, so it is counted.
    subdomain_length: int  # characters of the subdomain
    entropy: float  # Shannon entropy of the subdomain, in bits per character
    digit_ratio: float  # share of 0-9 digits in the subdomain


@dataclass(slots=True)
class DecodeStats:
    """Counters filled while decoding a packet source."""

    packets: int = 0  # every packet read
    queries: int = 0
    responses: int = 0
    skipped: int = 0  # DNS port, but malformed or incomplete message
    ignored: int = 0  # not DNS at all, or a TCP segment without data
