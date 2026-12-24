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


@dataclass(frozen=True, slots=True)
class GroupStats:
    """Indicators of one (machine, registered domain) group in one window: finds tunnels."""

    machine: str
    registered_domain: str  # "" for names without one (root name, a bare suffix)
    queries: int  # also the number of samples behind the means and the share
    queries_per_minute: float
    unique_subdomains: int  # distinct non-empty subdomains, case ignored
    txt_null_share: float  # share of TXT and NULL queries, 0 to 1
    mean_entropy: float
    mean_subdomain_length: float
    names: tuple[str, ...]  # distinct names queried, lower case, sorted


@dataclass(frozen=True, slots=True)
class MachineStats:
    """Indicators of one machine in one window, all domains together: finds DGA."""

    machine: str
    responses: int  # responses received; also the number of samples behind the rate
    nxdomain_responses: int
    nxdomain_rate: float  # 0 to 1; 0 when the machine received no response
    nxdomain_domains: int  # distinct registered domains answered NXDOMAIN
    nxdomain_names: tuple[str, ...]  # distinct names answered NXDOMAIN, lower case, sorted


@dataclass(frozen=True, slots=True)
class WindowResult:
    """Everything measured in one time window [start, end)."""

    start: float  # seconds since 1970-01-01 UTC, a multiple of the window length
    end: float
    groups: tuple[GroupStats, ...]
    machines: tuple[MachineStats, ...]  # every machine seen in the window


@dataclass(frozen=True, slots=True)
class RuleConfig:
    """Settings of one rule, read from config/rules.yaml."""

    enabled: bool
    threshold: float  # the rule triggers when the measured value is >= threshold
    weight: int  # points added to the score when the rule triggers


@dataclass(frozen=True, slots=True)
class ScoreConfig:
    """Score settings, read from the ``score`` section of config/rules.yaml."""

    rule_points_cap: int  # the sum of rule weights is capped here (60)
    model_points_max: int  # the model adds at most this many points (40)
    malicious_probability: float  # P(tunnel) + P(dga) needed to call a name malicious (0.80)
    names_for_full_model_points: int  # below this many names, model points shrink (20)
    suspect: int  # lowest score of the "suspect" level (40)
    critical: int  # lowest score of the "critical" level (70)


@dataclass(frozen=True, slots=True)
class Config:
    """The validated content of config/rules.yaml."""

    window_seconds: float
    min_samples: int  # samples needed before a rule on an average or a share may trigger
    rules: dict[str, RuleConfig]  # "R1" to "R7"
    score: ScoreConfig


@dataclass(frozen=True, slots=True)
class RuleResult:
    """A triggered rule: what was measured, against which limit, and why it matters."""

    rule_id: str
    measured: float
    limit: float
    weight: int
    reason: str  # readable sentence with the measured value and the limit


@dataclass(frozen=True, slots=True)
class ModelResult:
    """What the classifier says about the distinct names of one candidate."""

    malicious_share: float  # share of names called malicious, 0 to 1
    distinct_names: int
    reason: str | None  # readable sentence; None when no name is malicious


@dataclass(frozen=True, slots=True)
class Verdict:
    """The score of one candidate in one window: a (machine, domain) group, or a machine."""

    window_start: float
    window_end: float
    machine: str
    parent_domain: str | None  # None for the machine level (DGA)
    rules: tuple[RuleResult, ...]  # triggered rules
    rule_points: int  # sum of their weights, capped
    model_points: float  # 0 in rules-only mode
    score: int  # 0 to 100
    level: str  # "normal", "suspect" or "critical"
    reasons: tuple[str, ...]  # one per triggered rule, then the classifier's


@dataclass(slots=True)
class DecodeStats:
    """Counters filled while decoding a packet source."""

    packets: int = 0  # every packet read
    queries: int = 0
    responses: int = 0
    skipped: int = 0  # DNS port, but malformed or incomplete message
    ignored: int = 0  # not DNS at all, or a TCP segment without data
