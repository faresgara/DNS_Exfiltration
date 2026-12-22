"""Write synthetic DNS captures (PCAP files) for the tests and for manual checks.

This script only writes files. It never sends a packet: every MAC and IP address is set
explicitly, because Scapy fills a missing destination MAC by sending an ARP request.

Usage:
    python lab/generate_pcaps.py --output tests/fixtures
"""

import argparse
import base64
import random
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

SEED = 42
# 2026-01-15 10:00:00 UTC. A whole minute, so the 3 minutes of traffic fill 3 full windows.
START_TIME = 1768471200.0
DURATION = 180.0

RESOLVER_IP = "192.168.56.1"
NORMAL_HOST = "192.168.56.10"
TUNNEL_HOST = "192.168.56.11"
DGA_HOST = "192.168.56.12"
TUNNEL_DOMAIN = (b"tunnel", b"test")

# Well-known public names: realistic, and no personal data.
NORMAL_NAMES = [
    "www.wikipedia.org", "en.wikipedia.org", "www.google.com", "fonts.googleapis.com",
    "www.youtube.com", "i.ytimg.com", "github.com", "api.github.com", "www.ubuntu.com",
    "archive.ubuntu.com", "security.ubuntu.com", "www.python.org", "pypi.org",
    "files.pythonhosted.org", "docs.python.org", "www.mozilla.org", "detectportal.firefox.com",
    "www.bbc.co.uk", "www.lemonde.fr", "www.example.com", "cdn.jsdelivr.net",
    "login.microsoftonline.com", "time.windows.com", "ocsp.digicert.com", "stackoverflow.com",
]
DGA_SUFFIXES = ["com", "net", "org", "info", "biz"]
DGA_NXDOMAIN_SHARE = 0.9


@dataclass(frozen=True)
class Exchange:
    """One DNS query and its response, with everything needed to build both packets."""

    time: float
    client_ip: str
    client_port: int
    dns_id: int
    labels: tuple[bytes, ...]
    qtype: str
    rcode: str
    delay: float
    answer_data: bytes = b""

    @property
    def name(self) -> str:
        """Name as the decoder must report it: raw labels decoded as latin-1."""
        return ".".join(label.decode("latin-1") for label in self.labels)


@dataclass
class CaptureSummary:
    """What a generated file contains, so tests can compare it with the decoder's output."""

    packets: int = 0
    queries: list[tuple[str, str, str]] = field(default_factory=list)
    responses: list[tuple[str, str, str, str]] = field(default_factory=list)
    malformed: int = 0
    non_dns: int = 0


# --- Traffic generators -------------------------------------------------------------------


def normal_exchanges(rng: random.Random, start: float, duration: float) -> list[Exchange]:
    """Ordinary browsing: known names, A and AAAA, about one query every 1.5 s."""
    exchanges = []
    time = start + rng.uniform(0, 1)
    while time < start + duration:
        name = rng.choice(NORMAL_NAMES)
        exchanges.append(Exchange(
            time=time, client_ip=NORMAL_HOST, client_port=rng.randint(49152, 65535),
            dns_id=rng.randrange(65536), labels=tuple(name.encode().split(b".")),
            qtype=rng.choice(["A", "A", "AAAA"]), rcode="NOERROR",
            delay=rng.uniform(0.005, 0.05),
        ))
        time += rng.uniform(0.5, 2.5)
    return exchanges


def tunnel_exchanges(rng: random.Random, start: float, duration: float) -> list[Exchange]:
    """A tunnel: random data encoded in base32 under tunnel.test, TXT and NULL, ~3 per second."""
    exchanges = []
    time = start + rng.uniform(0, 1)
    while time < start + duration:
        encoded = base64.b32encode(rng.randbytes(rng.randint(30, 70)))
        encoded = encoded.rstrip(b"=").lower()
        # A DNS label holds at most 63 bytes, so long data is cut into several labels.
        data_labels = tuple(encoded[i:i + 63] for i in range(0, len(encoded), 63))
        exchanges.append(Exchange(
            time=time, client_ip=TUNNEL_HOST, client_port=rng.randint(49152, 65535),
            dns_id=rng.randrange(65536), labels=data_labels + TUNNEL_DOMAIN,
            qtype=rng.choice(["TXT", "TXT", "NULL"]), rcode="NOERROR",
            delay=rng.uniform(0.005, 0.05), answer_data=rng.randbytes(20),
        ))
        time += rng.uniform(0.2, 0.47)
    return exchanges


def dga_exchanges(rng: random.Random, start: float, duration: float) -> list[Exchange]:
    """A DGA: a different random domain each time, most of them answered NXDOMAIN."""
    exchanges = []
    used: set[str] = set()
    time = start + rng.uniform(0, 1)
    while time < start + duration:
        word = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(8, 16)))
        if word in used:
            continue
        used.add(word)
        rcode = "NXDOMAIN" if rng.random() < DGA_NXDOMAIN_SHARE else "NOERROR"
        exchanges.append(Exchange(
            time=time, client_ip=DGA_HOST, client_port=rng.randint(49152, 65535),
            dns_id=rng.randrange(65536),
            labels=(word.encode(), rng.choice(DGA_SUFFIXES).encode()),
            qtype="A", rcode=rcode, delay=rng.uniform(0.005, 0.05),
        ))
        time += rng.uniform(0.3, 1.0)
    return exchanges


# --- Packet building ----------------------------------------------------------------------


def mac_for(ip: str) -> str:
    """A fixed, locally administered MAC address derived from the IP's last byte."""
    return "02:00:00:00:00:%02x" % int(ip.rsplit(".", 1)[1])


def udp_packet(src: str, dst: str, sport: int, dport: int, payload: bytes,
               time: float) -> Packet:
    """An Ethernet/IPv4/UDP packet with explicit addresses, ready to be written to a file."""
    packet = (Ether(src=mac_for(src), dst=mac_for(dst)) / IP(src=src, dst=dst)
              / UDP(sport=sport, dport=dport) / Raw(load=payload))
    packet.time = round(time, 6)
    return packet


def build_answer(exchange: Exchange) -> dns.rdata.Rdata:
    """A plausible answer for a successful exchange, using documentation addresses."""
    if exchange.qtype == "A":
        text = "192.0.2.%d" % (exchange.dns_id % 254 + 1)
    elif exchange.qtype == "AAAA":
        text = "2001:db8::%x" % exchange.dns_id
    elif exchange.qtype == "TXT":
        text = '"%s"' % base64.b32encode(exchange.answer_data).decode().rstrip("=").lower()
    else:  # NULL has no text form in dnspython, so use the generic "\# length hex" syntax.
        text = r"\# %d %s" % (len(exchange.answer_data), exchange.answer_data.hex())
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(exchange.qtype), text)


def exchange_packets(exchange: Exchange) -> list[Packet]:
    """The query packet and the response packet of one exchange."""
    query = dns.message.make_query(dns.name.Name(exchange.labels + (b"",)), exchange.qtype)
    query.id = exchange.dns_id
    response = dns.message.make_response(query)
    response.set_rcode(dns.rcode.from_text(exchange.rcode))
    if exchange.rcode == "NOERROR":
        response.answer.append(
            dns.rrset.from_rdata(query.question[0].name, 300, build_answer(exchange)))
    return [
        udp_packet(exchange.client_ip, RESOLVER_IP, exchange.client_port, 53,
                   query.to_wire(), exchange.time),
        udp_packet(RESOLVER_IP, exchange.client_ip, 53, exchange.client_port,
                   response.to_wire(), exchange.time + exchange.delay),
    ]


def summarise(exchanges: list[Exchange]) -> CaptureSummary:
    """Expected decoder output for a list of exchanges."""
    return CaptureSummary(
        packets=2 * len(exchanges),
        queries=[(e.client_ip, e.name, e.qtype) for e in exchanges],
        responses=[(e.client_ip, e.name, e.qtype, e.rcode) for e in exchanges],
    )


def packets_of(exchanges: list[Exchange]) -> list[Packet]:
    """All packets of the exchanges, in time order as a real capture would be."""
    packets = [packet for exchange in exchanges for packet in exchange_packets(exchange)]
    return sorted(packets, key=lambda packet: packet.time)


# --- Broken and non-DNS traffic -----------------------------------------------------------


def dns_header(question_count: int) -> bytes:
    """A 12-byte DNS query header (id, flags with RD set, and the four section counts)."""
    return struct.pack("!HHHHHH", 0xBEEF, 0x0100, question_count, 0, 0, 0)


# Each payload is sent to port 53 but is not a valid DNS message with a question.
MALFORMED_PAYLOADS = [
    b"\x12\x34\x01\x00\x00",                          # shorter than the 12-byte header
    dns_header(1) + b"\x28abcde",                     # label claims 40 bytes, only 5 follow
    dns_header(1) + b"\xc0\x0c\x00\x01\x00\x01",      # compression pointer to itself (loop)
    dns_header(1) + b"\x80abc\x00\x00\x01\x00\x01",   # reserved label type
    dns_header(1) + b"\x03abc\x00\x00",               # question cut after the name
    dns_header(0),                                    # valid header but no question
]


def non_dns_packets(time: float) -> list[Packet]:
    """Traffic that the decoder must ignore: NTP, HTTP and ARP."""
    ntp = udp_packet(NORMAL_HOST, RESOLVER_IP, 50123, 123, b"\x1b" + bytes(47), time)
    http = (Ether(src=mac_for(NORMAL_HOST), dst=mac_for(RESOLVER_IP))
            / IP(src=NORMAL_HOST, dst=RESOLVER_IP)
            / TCP(sport=50124, dport=80, flags="PA", seq=1000, ack=2000)
            / Raw(load=b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"))
    http.time = round(time + 0.1, 6)
    arp = (Ether(src=mac_for(NORMAL_HOST), dst="ff:ff:ff:ff:ff:ff")
           / ARP(op=1, hwsrc=mac_for(NORMAL_HOST), psrc=NORMAL_HOST,
                 hwdst="00:00:00:00:00:00", pdst=RESOLVER_IP))
    arp.time = round(time + 0.2, 6)
    return [ntp, http, arp]


# --- Files --------------------------------------------------------------------------------


def write_truncated(path: Path, packets: list[Packet]) -> int:
    """Write the packets, then cut the file in the middle of the middle packet.

    Returns the number of complete packets left before the cut.
    """
    wrpcap(str(path), packets)
    complete = len(packets) // 2
    offset = 24  # PCAP global header
    for packet in packets[:complete]:
        offset += 16 + len(bytes(packet))  # record header + packet data
    cut = offset + 16 + len(bytes(packets[complete])) // 2
    data = path.read_bytes()
    path.write_bytes(data[:cut])
    return complete


def generate_all(output_dir: Path, seed: int = SEED) -> dict[str, CaptureSummary]:
    """Write every synthetic capture to ``output_dir`` and describe what each one contains."""
    output_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    normal = normal_exchanges(rng, START_TIME, DURATION)
    tunnel = tunnel_exchanges(rng, START_TIME, DURATION)
    dga = dga_exchanges(rng, START_TIME, DURATION)

    summaries = {}
    for file_name, exchanges in [("normal.pcap", normal), ("tunnel.pcap", tunnel),
                                 ("dga.pcap", dga), ("mixed.pcap", normal + tunnel + dga)]:
        wrpcap(str(output_dir / file_name), packets_of(exchanges))
        summaries[file_name] = summarise(exchanges)

    # malformed.pcap: a few valid exchanges, then broken DNS messages, then non-DNS traffic.
    valid = normal_exchanges(rng, START_TIME, 15.0)
    packets = packets_of(valid)
    time = START_TIME + 20.0
    for index, payload in enumerate(MALFORMED_PAYLOADS):
        packets.append(udp_packet(NORMAL_HOST, RESOLVER_IP, 50000 + index, 53, payload,
                                  time + index))
    packets.extend(non_dns_packets(time + len(MALFORMED_PAYLOADS)))
    wrpcap(str(output_dir / "malformed.pcap"), packets)
    summary = summarise(valid)
    summary.packets = len(packets)
    summary.malformed = len(MALFORMED_PAYLOADS)
    summary.non_dns = 3
    summaries["malformed.pcap"] = summary

    complete = write_truncated(output_dir / "corrupted.pcap", packets_of(normal))
    summaries["corrupted.pcap"] = CaptureSummary(packets=complete)
    return summaries


def main() -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description="Write synthetic DNS captures (no traffic sent).")
    parser.add_argument("--output", type=Path, default=Path("tests/fixtures"),
                        help="folder for the PCAP files (default: tests/fixtures)")
    parser.add_argument("--seed", type=int, default=SEED, help=f"random seed (default: {SEED})")
    args = parser.parse_args()
    if args.output.exists() and not args.output.is_dir():
        print(f"error: {args.output} exists and is not a folder", file=sys.stderr)
        return 1

    summaries = generate_all(args.output, args.seed)
    print(f"{'File':<16}{'Packets':>9}{'Queries':>9}{'Responses':>11}{'Malformed':>11}")
    for file_name, summary in summaries.items():
        print(f"{file_name:<16}{summary.packets:>9}{len(summary.queries):>9}"
              f"{len(summary.responses):>11}{summary.malformed:>11}")
    print("corrupted.pcap is cut in the middle of a packet: the count is of complete packets.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
