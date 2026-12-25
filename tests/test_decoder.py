"""Tests for decoding packets into DNS events."""

import struct
from pathlib import Path

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw

from dnsexfil.capture import read_pcap
from dnsexfil.decoder import decode_packet, decode_stream, split_tcp_messages
from dnsexfil.records import DecodeStats, DnsEvent
from lab.generate_pcaps import CaptureSummary

Generated = tuple[Path, dict[str, CaptureSummary]]

CLIENT = "192.168.56.10"
RESOLVER = "192.168.56.1"


def header(flags: int = 0x0100, questions: int = 1) -> bytes:
    """A DNS header written by hand: id, flags, then the four section counts."""
    return struct.pack("!HHHHHH", 0x1234, flags, questions, 0, 0, 0)


def question(*labels: bytes, qtype: int = 1) -> bytes:
    """A question section written by hand: length-prefixed labels, root, type, class IN."""
    name = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    return name + struct.pack("!HH", qtype, 1)


# A query for "ab<byte 0xBD>12.a.b.tunnel.test", type TXT (16). The second label is "a.b".
NON_ASCII_QUERY = header() + question(b"ab\xbd12", b"a.b", b"tunnel", b"test", qtype=16)
EXAMPLE_QUERY = header() + question(b"www", b"Example", b"com")
EXAMPLE_NXDOMAIN = header(flags=0x8183) + question(b"www", b"Example", b"com")  # QR + rcode 3


def ether() -> Packet:
    """An Ethernet header with explicit addresses.

    Without them, Scapy looks up the destination MAC and may send an ARP request.
    """
    return Ether(src="02:00:00:00:00:0a", dst="02:00:00:00:00:01")


def as_read_from_file(packet: Packet, time: float = 100.0) -> Packet:
    """Rebuild the packet from its bytes, as PcapReader would give it."""
    parsed = Ether(bytes(packet))
    parsed.time = time
    return parsed


def udp(payload: bytes, src: str = CLIENT, dst: str = RESOLVER,
        sport: int = 50000, dport: int = 53) -> Packet:
    """An IPv4/UDP packet carrying ``payload``."""
    return as_read_from_file(ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)
                             / Raw(load=payload))


def tcp(payload: bytes, sport: int = 50000, dport: int = 53) -> Packet:
    """An IPv4/TCP packet carrying ``payload``."""
    return as_read_from_file(ether() / IP(src=CLIENT, dst=RESOLVER)
                             / TCP(sport=sport, dport=dport, flags="PA") / Raw(load=payload))


def decode_one(packet: Packet) -> tuple[list[DnsEvent], DecodeStats]:
    """Decode a single packet with fresh counters."""
    stats = DecodeStats()
    return decode_packet(packet, stats), stats


def decode_file(path: Path) -> tuple[list[DnsEvent], DecodeStats]:
    """Decode a whole capture file."""
    stats = DecodeStats()
    return list(decode_stream(read_pcap(path), stats)), stats


# --- Generated captures -------------------------------------------------------------------


@pytest.mark.parametrize("file_name",
                         ["normal.pcap", "tunnel.pcap", "dga.pcap", "mixed.pcap"])
def test_decoded_counts_equal_generated_counts(generated: Generated, file_name: str) -> None:
    folder, summaries = generated
    _, stats = decode_file(folder / file_name)
    assert stats.queries == len(summaries[file_name].queries)
    assert stats.responses == len(summaries[file_name].responses)
    assert stats.skipped == 0
    assert stats.ignored == 0


def test_names_types_machines_and_codes_are_correct(generated: Generated) -> None:
    folder, summaries = generated
    events, _ = decode_file(folder / "mixed.pcap")
    queries = [(e.machine, e.name, e.qtype) for e in events if not e.is_response]
    responses = [(e.machine, e.name, e.qtype, e.rcode) for e in events if e.is_response]
    assert sorted(queries) == sorted(summaries["mixed.pcap"].queries)
    assert sorted(responses) == sorted(summaries["mixed.pcap"].responses)


def test_dga_capture_is_mostly_nxdomain(generated: Generated) -> None:
    folder, _ = generated
    events, _ = decode_file(folder / "dga.pcap")
    codes = [e.rcode for e in events if e.is_response]
    assert codes.count("NXDOMAIN") > 0.8 * len(codes)


def test_malformed_packets_are_skipped_and_valid_ones_kept(generated: Generated) -> None:
    folder, summaries = generated
    summary = summaries["malformed.pcap"]
    events, stats = decode_file(folder / "malformed.pcap")
    assert stats.packets == summary.packets
    assert stats.skipped == summary.malformed
    assert stats.ignored == summary.non_dns
    assert stats.queries == len(summary.queries)
    assert stats.responses == len(summary.responses)
    assert len(events) == stats.queries + stats.responses


def test_truncated_file_keeps_the_complete_packets(generated: Generated) -> None:
    folder, summaries = generated
    _, stats = decode_file(folder / "corrupted.pcap")
    complete = summaries["corrupted.pcap"].packets
    # The cut packet is counted as read but skipped: its DNS message is incomplete.
    assert stats.packets == complete + 1
    assert stats.queries + stats.responses == complete
    assert stats.skipped == 1


def test_timestamps_come_from_the_packets(generated: Generated) -> None:
    folder, _ = generated
    events, _ = decode_file(folder / "normal.pcap")
    # The generator starts at 2026-01-15 10:00:00 UTC and writes 3 minutes of traffic.
    assert all(1768471200 <= e.timestamp < 1768471200 + 181 for e in events)


# --- Hand-written packets -----------------------------------------------------------------


def test_query_fields() -> None:
    events, stats = decode_one(udp(EXAMPLE_QUERY))
    assert stats.queries == 1
    [event] = events
    assert event.machine == CLIENT  # a query belongs to its source
    assert not event.is_response
    assert event.name == "www.Example.com"  # original spelling kept
    assert event.name_lower == "www.example.com"
    assert event.labels == ("www", "Example", "com")
    assert event.qtype == "A"
    assert event.rcode is None
    assert event.size == len(EXAMPLE_QUERY)
    assert event.transport == "udp"
    assert event.timestamp == 100.0


def test_response_belongs_to_its_destination() -> None:
    events, stats = decode_one(udp(EXAMPLE_NXDOMAIN, src=RESOLVER, dst=CLIENT,
                                   sport=53, dport=50000))
    assert stats.responses == 1
    [event] = events
    assert event.is_response
    assert event.machine == CLIENT
    assert event.rcode == "NXDOMAIN"


def test_non_ascii_name_has_no_extra_digits() -> None:
    [event], _ = decode_one(udp(NON_ASCII_QUERY))
    assert event.labels == ("ab\u00bd12", "a.b", "tunnel", "test")
    assert event.name == "ab\u00bd12.a.b.tunnel.test"
    assert "189" not in event.name  # dnspython's to_text() would have written "\189"
    assert sum(char.isdigit() for char in event.name) == 2
    assert event.qtype == "TXT"


def test_dot_inside_a_label_is_not_a_separator() -> None:
    [event], _ = decode_one(udp(NON_ASCII_QUERY))
    assert len(event.labels) == 4
    assert event.labels[1] == "a.b"


def test_root_name_does_not_crash() -> None:
    [event], _ = decode_one(udp(header() + question(qtype=2)))  # NS query for the root
    assert event.name == ""
    assert event.labels == ()


def test_unknown_record_type_is_kept() -> None:
    [event], _ = decode_one(udp(header() + question(b"x", b"test", qtype=65399)))
    assert event.qtype == "TYPE65399"


def test_ipv6_query_is_decoded() -> None:
    packet = as_read_from_file(ether() / IPv6(src="fd00::10", dst="fd00::1")
                               / UDP(sport=50000, dport=53) / Raw(load=EXAMPLE_QUERY))
    [event], _ = decode_one(packet)
    assert event.machine == "fd00::10"


# --- DNS over TCP -------------------------------------------------------------------------


def with_length(message: bytes) -> bytes:
    """Prefix a message with its 2-byte length, as DNS over TCP does."""
    return len(message).to_bytes(2, "big") + message


def test_one_dns_message_over_tcp_is_decoded() -> None:
    events, stats = decode_one(tcp(with_length(EXAMPLE_QUERY)))
    assert stats.queries == 1
    assert events[0].transport == "tcp"
    assert events[0].name == "www.Example.com"
    assert events[0].size == len(EXAMPLE_QUERY)


def test_two_dns_messages_in_one_tcp_segment() -> None:
    events, stats = decode_one(tcp(with_length(EXAMPLE_QUERY) + with_length(NON_ASCII_QUERY)))
    assert stats.queries == 2
    assert [e.qtype for e in events] == ["A", "TXT"]


def test_incomplete_tcp_message_is_skipped() -> None:
    events, stats = decode_one(tcp(with_length(EXAMPLE_QUERY)[:-5]))
    assert events == []
    assert stats.skipped == 1


def test_tcp_segment_without_data_is_ignored() -> None:
    events, stats = decode_one(tcp(b""))
    assert events == []
    assert stats.ignored == 1
    assert stats.skipped == 0


@pytest.mark.parametrize("payload, messages, incomplete", [
    (b"", [], 0),
    (b"\x00\x03abc", [b"abc"], 0),
    (b"\x00\x01a\x00\x02bc", [b"a", b"bc"], 0),
    (b"\x00", [], 1),  # length prefix cut in half
    (b"\x00\x05ab", [], 1),  # message shorter than announced
    (b"\x00\x01a\x00\x09b", [b"a"], 1),  # second message incomplete
])
def test_split_tcp_messages(payload: bytes, messages: list[bytes], incomplete: int) -> None:
    assert split_tcp_messages(payload) == (messages, incomplete)


# --- Traffic that is not DNS --------------------------------------------------------------


def test_udp_on_another_port_is_ignored() -> None:
    events, stats = decode_one(udp(EXAMPLE_QUERY, dport=5353))  # mDNS, not port 53
    assert events == []
    assert stats.ignored == 1


def test_dns_quoted_in_an_icmp_error_is_not_a_query() -> None:
    # "Port unreachable" carries a copy of the packet that failed: counting it would add a
    # query that the machine never sent.
    failed = IP(src=CLIENT, dst=RESOLVER) / UDP(sport=50000, dport=53) / Raw(load=EXAMPLE_QUERY)
    packet = as_read_from_file(ether() / IP(src=RESOLVER, dst=CLIENT)
                               / ICMP(type=3, code=3) / failed)
    stats = DecodeStats()
    assert decode_packet(packet, stats) == []
    assert (stats.ignored, stats.queries) == (1, 0)


@pytest.mark.parametrize("code, name", [(0, "NOERROR"), (3, "NXDOMAIN"), (5, "REFUSED"),
                                        (9, "NOTAUTH"), (15, "15")])
def test_response_codes(code: int, name: str) -> None:
    wire = header(flags=0x8180 | code) + question(b"www", b"example", b"com")
    [event] = decode_packet(udp(wire, sport=53, dport=50000), DecodeStats())
    assert event.rcode == name


def test_packet_without_ip_is_ignored() -> None:
    events, stats = decode_one(as_read_from_file(ether() / Raw(load=b"hello")))
    assert events == []
    assert stats.ignored == 1
