"""Turn captured packets into DnsEvent objects.

Scapy finds the IP and UDP/TCP layers; dnspython parses the names. Only the header and the
question of a DNS message are read: a broken answer section must not hide the query name, and
building the whole message would double the decoding time.
"""

import logging
import struct
from collections.abc import Iterable, Iterator
from functools import lru_cache

import dns.exception
import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import NoPayload, Packet, Raw

from dnsexfil.records import DecodeStats, DnsEvent

logger = logging.getLogger(__name__)

DNS_PORT = 53
TCP_LENGTH_PREFIX = 2  # DNS over TCP puts the message length in 2 bytes before each message
DNS_HEADER = struct.Struct("!HHHHHH")  # id, flags, then the number of entries of 4 sections
QUESTION_END = struct.Struct("!HH")  # type and class, after the name
RCODE_MASK = 0x000F  # the response code is in the last 4 bits of the flags

# The same few types and codes come back in every message.
_type_name = lru_cache(maxsize=1024)(dns.rdatatype.to_text)
_rcode_name = lru_cache(maxsize=16)(dns.rcode.to_text)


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
    ip_layer, transport_layer = find_layers(packet)
    if ip_layer is None or transport_layer is None or not _uses_dns_port(transport_layer):
        stats.ignored += 1
        return []

    payload = _payload_bytes(transport_layer)
    if type(transport_layer) is UDP:
        messages = [payload]
        transport = "udp"
    else:
        if not payload:  # handshake or acknowledgement: no DNS message inside
            stats.ignored += 1
            return []
        messages, incomplete = split_tcp_messages(payload)
        stats.skipped += incomplete
        transport = "tcp"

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


def find_layers(packet: Packet) -> tuple[Packet | None, Packet | None]:
    """The IP layer and the UDP or TCP layer of a packet, None for a missing one.

    One walk through the layers, from the outside to the inside: asking Scapy for each kind of
    layer ("UDP in packet") walks through them again every time. ``type(...) is`` is exact on
    purpose: an ICMP error quotes the packet that failed in a subclass of UDP, and that copy
    must not be counted as a query.
    """
    ip_layer = None
    layer = packet
    while type(layer) is not NoPayload:
        if type(layer) in (IP, IPv6):
            ip_layer = layer
        elif type(layer) in (UDP, TCP):
            return ip_layer, layer
        layer = layer.payload
    return ip_layer, None


def _payload_bytes(layer: Packet) -> bytes:
    """The bytes carried by a UDP or TCP layer."""
    payload = layer.payload
    if type(payload) is Raw and type(payload.payload) is NoPayload:
        return payload.load  # the usual case: no need to rebuild the bytes
    return bytes(payload)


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
        _, flags, question_count, _, _, _ = DNS_HEADER.unpack_from(wire)
        questions = []
        offset = DNS_HEADER.size
        for _ in range(question_count):  # one in practice; all of them must be readable
            name, name_size = dns.name.from_wire(wire, offset)
            offset += name_size
            questions.append((name, QUESTION_END.unpack_from(wire, offset)[0]))
            offset += QUESTION_END.size
    except (dns.exception.DNSException, struct.error) as error:
        logger.debug("Skipped malformed DNS message from %s: %s", src, error)
        return None
    if not questions:
        logger.debug("Skipped DNS message without a question from %s", src)
        return None

    question_name, question_type = questions[0]
    # Never use to_text(): it writes byte 189 as "\189", which would add false digits.
    labels = tuple(label.decode("latin-1") for label in question_name.labels if label)
    is_response = bool(flags & dns.flags.QR)
    return DnsEvent(
        timestamp=timestamp,
        machine=dst if is_response else src,
        is_response=is_response,
        name=".".join(labels),
        labels=labels,
        qtype=_type_name(question_type),
        rcode=_rcode_name(flags & RCODE_MASK) if is_response else None,
        size=len(wire),
        transport=transport,
    )
