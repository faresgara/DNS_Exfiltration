"""Split a domain name into subdomain, registered domain and public suffix, without network.

"b.co.uk" is the registered domain of "a.b.co.uk" because "co.uk" is a public suffix: taking
the last two labels would wrongly give "co.uk". The Public Suffix List says which endings are
public suffixes; tldextract ships a copy of it.
"""

import re
from collections.abc import Sequence

import tldextract

from dnsexfil.records import DomainParts

# suffix_list_urls=(): use the copy shipped with tldextract. By default tldextract downloads
# the list, and the tool must never make a network connection (passive tool, isolated lab).
# cache_dir=None: write no cache file.
# extra_suffixes: ".test" is reserved for testing (RFC 6761) and absent from the list, but
# the lab's tunnel domain is tunnel.test; without it, every lab name would have parent "test".
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, extra_suffixes=["test"])

# tldextract reads its input like a URL: "/", "?" or ":" in a label cut the name, and "@"
# drops what comes before it. Tunnel labels may contain any byte, so only plain labels are
# shown to tldextract; any other label is replaced by a placeholder that is never a suffix.
_PLAIN_LABEL = re.compile(r"[a-z0-9_-]+")
_PLACEHOLDER = "_"


def split_name(labels: Sequence[str]) -> DomainParts:
    """Split a name, given as its labels, into subdomain, registered domain and suffix.

    tldextract only says how many labels the suffix has; the labels themselves are cut here,
    from the right, so no byte inside a label can change the result.
    """
    if not labels:
        return DomainParts(subdomain=(), registered_domain="", suffix="")
    lowered = [label.lower() for label in labels]
    suffix_size = suffix_label_count(lowered)
    if suffix_size == 0 and len(labels) >= 2:
        # Unknown ending (.corp, .lan, .home): treat the last label as the suffix, so that
        # "abc.def.corp" gives "def.corp" rather than grouping a whole network under "corp".
        suffix_size = 1

    suffix = ".".join(lowered[len(labels) - suffix_size:])
    owner_size = suffix_size + 1
    if len(labels) < owner_size:  # the name is only a suffix, e.g. "com"
        return DomainParts(subdomain=(), registered_domain="", suffix=suffix)
    return DomainParts(
        subdomain=tuple(labels[:len(labels) - owner_size]),
        registered_domain=".".join(lowered[len(labels) - owner_size:]),
        suffix=suffix,
    )


def suffix_label_count(lowered_labels: Sequence[str]) -> int:
    """Number of labels at the end of the name that form a known public suffix (0 if none)."""
    safe = [label if _PLAIN_LABEL.fullmatch(label) else _PLACEHOLDER
            for label in lowered_labels]
    suffix = _EXTRACTOR(".".join(safe)).suffix
    return suffix.count(".") + 1 if suffix else 0
