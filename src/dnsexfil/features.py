"""Indicators. Phase 2: per-query indicators (BF3), as small pure functions.

Entropy, digit ratio and subdomain length are measured on the subdomain only: the registered
domain is the same for every query of a tunnel, while the hidden data lives in the subdomain.
"""

import math
from collections import Counter

from dnsexfil.domains import split_name
from dnsexfil.records import DnsEvent, QueryFeatures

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
