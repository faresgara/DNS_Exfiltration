"""Packet sources. Phase 1: PCAP and PCAPNG files only.

This module only reads packets. It never sends any.
"""

from collections.abc import Iterator
from pathlib import Path

from scapy.error import Scapy_Exception
from scapy.packet import Packet
from scapy.utils import PcapReader

# Importing these layers registers them, so Scapy can dissect Ethernet, IPv4 and IPv6 frames.
import scapy.layers.inet  # noqa: F401
import scapy.layers.inet6  # noqa: F401
import scapy.layers.l2  # noqa: F401


class CaptureError(Exception):
    """An expected problem with a packet source. The message is shown to the user as is."""


def read_pcap(path: Path) -> Iterator[Packet]:
    """Open a PCAP or PCAPNG file and return an iterator over its packets.

    The file is read as a stream, one packet at a time, so its size does not matter.
    Raises CaptureError immediately if the file is missing or is not a capture.
    """
    path = Path(path)
    if not path.exists():
        raise CaptureError(f"File not found: {path}")
    if not path.is_file():
        raise CaptureError(f"Not a file: {path}")
    try:
        file = path.open("rb")
    except OSError as error:
        raise CaptureError(f"Cannot open {path}: {error.strerror}") from error
    try:
        reader = PcapReader(file)
    except (Scapy_Exception, EOFError, OSError) as error:
        # Scapy leaves the file open when it refuses it. Close it here: on Windows an open
        # file cannot be deleted (the interface deletes its temporary copy of each upload).
        file.close()
        raise CaptureError(f"Not a valid PCAP or PCAPNG file: {path}") from error
    return _packets(reader)


def _packets(reader: PcapReader) -> Iterator[Packet]:
    """Yield the reader's packets and close the file when done, even if the caller stops."""
    with reader:
        yield from reader
