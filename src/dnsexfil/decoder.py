"""Turn captured packets into DnsEvent objects.

Scapy finds the IP and UDP/TCP layers; dnspython parses the DNS message itself. Only the
header and the question are read: a broken answer section must not hide the query name.
"""

import logging
from collections.abc import Iterable, Iterator

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet

from dnsexfil.records import DecodeStats, DnsEvent

logger = logging.getLogger(__name__)

DNS_PORT = 53
TCP_LENGTH_PREFIX = 2  # DNS over TCP puts the message length in 2 bytes before each message


def decode_stream(packets: Iterable[Packet | None],
                  stats: DecodeStats) -> Iterator[DnsEvent | None]:
    """Decode packets one by one, updating ``stats``, and yield the DNS events found.

    A None means "no packet is waiting" (live source only, never a PCAP file). It is passed on
    as it is, so that the analysis can check the clock.
    """
    for packet in packets:
        if packet is None:
            yield None
        else:
            yield from decode_packet(packet, stats)


def decode_packet(packet: Packet, stats: DecodeStats) -> list[DnsEvent]:
    """Decode one packet into zero, one or several DNS events, and update ``stats``.

    A list, because one TCP segment can carry several DNS messages.
    """
    stats.packets += 1
    if IP in packet:
        ip_layer = packet[IP]
    elif IPv6 in packet:
        ip_layer = packet[IPv6]
    else:
        stats.ignored += 1
        return []

    if UDP in packet and _uses_dns_port(packet[UDP]):
        messages = [bytes(packet[UDP].payload)]
        transport = "udp"
    elif TCP in packet and _uses_dns_port(packet[TCP]):
        payload = bytes(packet[TCP].payload)
        if not payload:  # handshake or acknowledgement: no DNS message inside
            stats.ignored += 1
            return []
        messages, incomplete = split_tcp_messages(payload)
        stats.skipped += incomplete
        transport = "tcp"
    else:
        stats.ignored += 1
        return []

    events = []
    for wire in messages:
        event = decode_message(wire, float(packet.time), ip_layer.src, ip_layer.dst, transport)
        if event is None:
            stats.skipped += 1
        elif event.is_response:
            stats.responses += 1
            events.append(event)
        else:
            stats.queries += 1
            events.append(event)
    return events


def _uses_dns_port(layer: Packet) -> bool:
    """True if the UDP or TCP layer has port 53 on either side."""
    return DNS_PORT in (layer.sport, layer.dport)


def split_tcp_messages(payload: bytes) -> tuple[list[bytes], int]:
    """Split a TCP payload into DNS messages, using each message's 2-byte length prefix.

    Returns the complete messages and the number of incomplete ones (0 or 1). A message that
    continues in another segment is not reassembled: this is a documented limit.
    """
    messages = []
    offset = 0
    while offset < len(payload):
        start = offset + TCP_LENGTH_PREFIX
        if start > len(payload):
            return messages, 1
        length = int.from_bytes(payload[offset:start], "big")
        end = start + length
        if end > len(payload):
            return messages, 1
        messages.append(payload[start:end])
        offset = end
    return messages, 0


def decode_message(wire: bytes, timestamp: float, src: str, dst: str,
                   transport: str) -> DnsEvent | None:
    """Decode one DNS message, or return None if it is malformed or has no question."""
    try:
        message = dns.message.from_wire(wire, question_only=True)
    except dns.exception.DNSException as error:
        logger.debug("Skipped malformed DNS message from %s: %s", src, error)
        return None
    if not message.question:
        logger.debug("Skipped DNS message without a question from %s", src)
        return None

    question = message.question[0]
    # Never use to_text(): it writes byte 189 as "\189", which would add false digits.
    labels = tuple(label.decode("latin-1") for label in question.name.labels if label)
    is_response = bool(message.flags & dns.flags.QR)
    return DnsEvent(
        timestamp=timestamp,
        machine=dst if is_response else src,
        is_response=is_response,
        name=".".join(labels),
        labels=labels,
        qtype=dns.rdatatype.to_text(question.rdtype),
        rcode=dns.rcode.to_text(message.rcode()) if is_response else None,
        size=len(wire),
        transport=transport,
    )
