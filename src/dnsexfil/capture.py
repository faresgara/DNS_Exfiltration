"""Packet sources: PCAP and PCAPNG files, and live capture on a network interface.

This module only reads packets. It never sends any.
"""

import logging
import queue
import struct
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from scapy.config import conf
from scapy.error import Scapy_Exception
from scapy.interfaces import NetworkInterface
from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer
from scapy.supersocket import SuperSocket
from scapy.utils import PcapReader

# Importing these modules registers them: scapy.arch finds the network interfaces, and the
# layers let Scapy dissect Ethernet, IPv4 and IPv6 frames.
import scapy.arch  # noqa: F401
import scapy.layers.inet  # noqa: F401
import scapy.layers.inet6  # noqa: F401
import scapy.layers.l2  # noqa: F401

logger = logging.getLogger(__name__)

# Scapy reports a damaged file with "Pcap: packet has been truncated", or not at all. The user
# gets a clearer message instead (see CaptureFile.damaged_after).
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

DNS_FILTER = "port 53"  # UDP and TCP, both directions
POLL_SECONDS = 0.5  # how often the clock is checked when no packet arrives
QUEUE_SIZE = 100_000  # limits the memory used if packets arrive faster than the analysis
START_TIMEOUT_SECONDS = 5.0

# First 4 bytes of a PCAP file -> byte order. Two variants: times in micro- or nanoseconds.
PCAP_MAGIC = {b"\xd4\xc3\xb2\xa1": "<", b"\x4d\x3c\xb2\xa1": "<",
              b"\xa1\xb2\xc3\xd4": ">", b"\xa1\xb2\x3c\x4d": ">"}
PCAP_HEADER_SIZE = 24
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"  # also the type of the block that opens a PCAPNG section
PCAPNG_ORDER = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
PCAPNG_PACKET_BLOCKS = (2, 3, 6)
PCAPNG_MIN_BLOCK = 12  # type, length, and the length repeated at the end


class CaptureError(Exception):
    """An expected problem with a packet source. The message is shown to the user as is."""


# --- PCAP files ---------------------------------------------------------------------------


class CaptureFile(Iterator[Packet]):
    """The packets of a file, one at a time. The file is closed after the last one."""

    def __init__(self, reader: PcapReader, damaged_after: int | None) -> None:
        self.damaged_after = damaged_after  # complete packets before the damage, None if intact
        self._reader = reader

    def __next__(self) -> Packet:
        try:
            return next(self._reader)
        except StopIteration:
            self.close()
            raise

    def close(self) -> None:
        """Close the file, for a caller that stops before the end."""
        self._reader.close()


def read_pcap(path: Path) -> CaptureFile:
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
    damaged_after = find_damage(file)
    file.seek(0)
    try:
        reader = PcapReader(file)
    except (Scapy_Exception, EOFError, OSError) as error:
        # Scapy leaves the file open when it refuses it. Close it here: on Windows an open
        # file cannot be deleted (the interface deletes its temporary copy of each upload).
        file.close()
        raise CaptureError(f"Not a valid PCAP or PCAPNG file: {path}") from error
    return CaptureFile(reader, damaged_after)


def find_damage(file: BinaryIO) -> int | None:
    """Number of complete packets before the damage, or None if the file is intact.

    A capture is a chain: each packet announces its size, which tells where the next one
    starts. The chain is followed without reading the packets. It must end exactly at the end
    of the file; otherwise, the file is cut or a size was corrupted.
    """
    size = file.seek(0, 2)
    file.seek(0)
    magic = file.read(4)
    if magic in PCAP_MAGIC:
        return _find_pcap_damage(file, size, PCAP_MAGIC[magic])
    if magic == PCAPNG_MAGIC:
        return _find_pcapng_damage(file)
    return None  # not a format we know: PcapReader decides


def _find_pcap_damage(file: BinaryIO, size: int, order: str) -> int | None:
    record = struct.Struct(order + "IIII")  # seconds, microseconds, size in the file, real size
    position, packets = PCAP_HEADER_SIZE, 0
    while position < size:
        file.seek(position)
        header = file.read(record.size)
        if len(header) < record.size:
            return packets
        position += record.size + record.unpack(header)[2]
        if position > size:
            return packets
        packets += 1
    return None


def _find_pcapng_damage(file: BinaryIO) -> int | None:
    order, position, packets = "<", 0, 0
    while True:
        file.seek(position)
        header = file.read(PCAPNG_MIN_BLOCK)
        if not header:
            return None
        if len(header) < PCAPNG_MIN_BLOCK:
            return packets
        if header[:4] == PCAPNG_MAGIC:  # a new section, which may change the byte order
            order = PCAPNG_ORDER.get(header[8:], order)
        kind, length = struct.unpack(order + "II", header[:8])
        if length < PCAPNG_MIN_BLOCK or length % 4:
            return packets
        file.seek(position + length - 4)
        if file.read(4) != header[4:8]:  # the length is written again at the end of the block
            return packets
        packets += kind in PCAPNG_PACKET_BLOCKS
        position += length


# --- Live capture -------------------------------------------------------------------------


def list_interfaces() -> list[NetworkInterface]:
    """The network interfaces of this computer, sorted by name."""
    _check_npcap()
    return sorted(conf.ifaces.values(), key=lambda interface: interface.name)


def find_interface(name: str) -> NetworkInterface:
    """The interface with exactly this name. Raises CaptureError if there is none."""
    for interface in list_interfaces():
        if interface.name == name:
            return interface
    raise CaptureError(f"Unknown interface: {name!r}. "
                       "List the available names with: python -m dnsexfil live --list-interfaces")


def open_interface(interface: NetworkInterface) -> SuperSocket:
    """Start listening to DNS traffic on an interface. The socket is only ever read.

    Opened here, before the capture thread starts, so that a problem is reported at once.
    """
    try:
        return interface.l2listen()(iface=interface, filter=DNS_FILTER)
    except PermissionError as error:
        raise CaptureError(f"No permission to capture on {interface.name}: use an administrator "
                           "terminal on Windows, or sudo on Linux") from error
    except (OSError, Scapy_Exception) as error:
        raise CaptureError(f"Cannot capture on {interface.name}: {error}. Check that the "
                           "interface is active and that you have the rights (administrator "
                           "terminal on Windows, sudo on Linux)") from error


def _check_npcap() -> None:
    """Windows cannot capture packets without the Npcap driver."""
    if sys.platform == "win32" and not conf.use_pcap:
        raise CaptureError("Npcap is not installed or not running. It is included with "
                           "Wireshark, or available at https://npcap.com")


class LiveCapture:
    """Packets of an open socket, as they arrive, until ``duration`` or ``stop``.

    Two workers share a queue, like a waiter and a cook with a tray between them: a background
    thread only captures, and the caller of ``packets`` analyses. A slow analysis therefore
    does not make the capture miss packets.
    """

    def __init__(self, socket: SuperSocket, stop: threading.Event,
                 duration: float | None = None) -> None:
        self.dropped = 0  # packets lost because the queue was full
        self.failed = False  # True if the interface stopped by itself
        self._socket = socket
        self._stop = stop
        self._duration = duration
        self._queue: queue.Queue[Packet] = queue.Queue(maxsize=QUEUE_SIZE)

    def packets(self) -> Iterator[Packet | None]:
        """Yield each packet, and None whenever no packet is waiting: time to check the clock.

        The clock must not be checked while packets are waiting: they may belong to the window
        that the clock would close.
        """
        started = threading.Event()
        # store=False: Scapy must not keep every packet in memory.
        sniffer = AsyncSniffer(opened_socket=self._socket, prn=self._enqueue, store=False,
                               started_callback=started.set)
        sniffer.start()
        try:
            started.wait(START_TIMEOUT_SECONDS)
            deadline = None if self._duration is None else time.monotonic() + self._duration
            while not self._stop.is_set():
                if deadline is not None and time.monotonic() >= deadline:
                    break
                if not sniffer.thread.is_alive():
                    self.failed = True
                    break
                try:
                    yield self._queue.get(timeout=POLL_SECONDS)
                except queue.Empty:
                    pass
                if self._queue.empty():
                    yield None
        finally:
            if sniffer.running and sniffer.thread.is_alive():
                sniffer.stop()
            self._socket.close()
        # The capture is over, but the packets already received must still be analysed.
        while not self._queue.empty():
            yield self._queue.get()

    def _enqueue(self, packet: Packet) -> None:
        """Called by the capture thread for each packet. Must be fast and never block."""
        try:
            self._queue.put_nowait(packet)
        except queue.Full:
            self.dropped += 1
