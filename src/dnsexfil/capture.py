"""Packet sources: PCAP and PCAPNG files, and live capture on a network interface.

This module only reads packets. It never sends any.
"""

import logging
import queue
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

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

DNS_FILTER = "port 53"  # UDP and TCP, both directions
POLL_SECONDS = 0.5  # how often the clock is checked when no packet arrives
QUEUE_SIZE = 100_000  # limits the memory used if packets arrive faster than the analysis
START_TIMEOUT_SECONDS = 5.0


class CaptureError(Exception):
    """An expected problem with a packet source. The message is shown to the user as is."""


# --- PCAP files ---------------------------------------------------------------------------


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
