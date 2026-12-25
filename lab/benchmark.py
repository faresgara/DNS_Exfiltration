"""Measure the speed targets of the project (section 6 of the requirements). Offline.

- a PCAP of 100,000 DNS queries analysed in less than 60 s;
- a prediction in less than 1 ms per name.

Two captures are written to a temporary folder, deleted at the end. Every query has its
response, so each file holds 200,000 packets:
- "mixed": 20 normal machines, one tunnel and one DGA;
- "tunnel": the hardest case, only long names that are all different.

The time is the one of the real command, with the classifier, from start to exit. Close the
other programs first, run it three times and keep the slowest value.
"""

import argparse
import dataclasses
import heapq
import platform
import random
import struct
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable, Iterator
from itertools import islice
from pathlib import Path

import dns.rcode
import dns.rdatatype

from dnsexfil.capture import read_pcap
from dnsexfil.classifier import load_model
from dnsexfil.decoder import decode_stream
from dnsexfil.records import DecodeStats

# "python lab/benchmark.py" only looks for modules in lab/: add the project folder.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lab.generate_pcaps import (RESOLVER_IP, SEED, TUNNEL_DOMAIN, TUNNEL_HOST,  # noqa: E402
                                Exchange, dga_exchanges, normal_exchanges, tunnel_exchanges)

START = 1_768_471_200.0  # 2026-01-15 10:00:00 UTC
NORMAL_MACHINES = 20
TARGET_SECONDS = 60.0
TARGET_MS_PER_NAME = 1.0
NAMES_TO_PREDICT = 5000
MODEL = Path("models/classifier.joblib")


def mixed_traffic(rng: random.Random, queries: int) -> Iterator[Exchange]:
    """Twenty normal machines, one tunnel and one DGA, in time order."""
    duration = queries / 15  # about 18 queries per second in total: always enough
    machines = [tunnel_exchanges(rng, START, duration), dga_exchanges(rng, START, duration)]
    for number in range(NORMAL_MACHINES):
        machines.append([dataclasses.replace(exchange, client_ip=f"192.168.56.{100 + number}")
                         for exchange in normal_exchanges(rng, START, duration)])
    return islice(heapq.merge(*machines, key=lambda exchange: exchange.time), queries)


def tunnel_traffic(rng: random.Random, queries: int) -> Iterator[Exchange]:
    """One dnscat2-like tunnel: 180 hexadecimal characters, 4 queries per second."""
    for number in range(queries):
        data = rng.randbytes(90).hex().encode()
        labels = tuple(data[i:i + 60] for i in range(0, len(data), 60))
        yield Exchange(time=START + number / 4, client_ip=TUNNEL_HOST, client_port=50000,
                       dns_id=number % 65536, labels=labels + TUNNEL_DOMAIN, qtype="TXT",
                       rcode="NOERROR", delay=0.02)


# The packets are built by hand: Scapy would need minutes for 200,000 of them.


def frame(source: str, destination: str, source_port: int, destination_port: int,
          message: bytes) -> bytes:
    """An Ethernet/IPv4/UDP packet. The checksums are 0: nobody checks them in a file."""
    ethernet = bytes.fromhex("020000000001" "020000000002" "0800")
    addresses = b"".join(bytes(int(part) for part in ip.split("."))
                         for ip in (source, destination))
    ip_header = struct.pack("!BBHHHBBH", 0x45, 0, 28 + len(message), 0, 0, 64, 17, 0)
    udp_header = struct.pack("!HHHH", source_port, destination_port, 8 + len(message), 0)
    return ethernet + ip_header + addresses + udp_header + message


def exchange_frames(exchange: Exchange) -> list[tuple[float, bytes]]:
    """The query and the response of an exchange, with their times."""
    question = b"".join(bytes([len(label)]) + label for label in exchange.labels)
    question += struct.pack("!BHH", 0, dns.rdatatype.from_text(exchange.qtype), 1)
    flags = 0x8180 | dns.rcode.from_text(exchange.rcode)
    query = struct.pack("!HHHHHH", exchange.dns_id, 0x0100, 1, 0, 0, 0) + question
    response = struct.pack("!HHHHHH", exchange.dns_id, flags, 1, 0, 0, 0) + question
    client, port = exchange.client_ip, exchange.client_port
    return [(exchange.time, frame(client, RESOLVER_IP, port, 53, query)),
            (exchange.time + exchange.delay, frame(RESOLVER_IP, client, 53, port, response))]


def write_capture(path: Path, exchanges: Iterable[Exchange]) -> None:
    """Write the packets of the exchanges in time order."""
    packets = [packet for exchange in exchanges for packet in exchange_frames(exchange)]
    packets.sort(key=lambda packet: packet[0])
    with path.open("wb") as file:
        file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for moment, data in packets:
            seconds, fraction = divmod(moment, 1)
            file.write(struct.pack("<IIII", int(seconds), int(fraction * 1e6), len(data),
                                   len(data)) + data)


def time_command(capture: Path) -> float:
    """Seconds taken by the real command, from start to exit."""
    command = [sys.executable, "-m", "dnsexfil", "pcap", str(capture), "--model", str(MODEL)]
    start = time.perf_counter()
    subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
    return time.perf_counter() - start


def prediction_ms(capture: Path) -> float:
    """Milliseconds per name, for one batch of distinct names of the capture."""
    model = load_model(MODEL)
    names = dict.fromkeys(event.name_lower
                          for event in decode_stream(read_pcap(capture), DecodeStats()))
    batch = list(islice(names, NAMES_TO_PREDICT))
    start = time.perf_counter()
    model.predict_proba(batch)
    return (time.perf_counter() - start) * 1000 / len(batch)


def verdict(value: float, target: float) -> str:
    """Target reached or not."""
    return "OK" if value < target else "MISSED"


def main() -> int:
    """Write the captures, measure, print. Exit code 1 if a target is missed."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--queries", type=int, default=100_000,
                        help="queries per capture (default: 100000, the size of the target)")
    args = parser.parse_args()
    if args.queries < 100:
        parser.error("--queries must be at least 100")
    target = TARGET_SECONDS * args.queries / 100_000
    print(f"Python {platform.python_version()} on {platform.system()}, {platform.processor()}")
    reached = []
    with tempfile.TemporaryDirectory(prefix="dnsexfil-benchmark-") as folder:
        for name, traffic in (("mixed", mixed_traffic), ("tunnel", tunnel_traffic)):
            capture = Path(folder) / f"{name}.pcap"
            write_capture(capture, traffic(random.Random(SEED), args.queries))
            seconds, per_name = time_command(capture), prediction_ms(capture)
            reached += [seconds < target, per_name < TARGET_MS_PER_NAME]
            print(f"{name:<8} {args.queries} queries: {seconds:5.1f} s "
                  f"(target < {target:g} s) {verdict(seconds, target)}   prediction: "
                  f"{per_name:.3f} ms per name (target < {TARGET_MS_PER_NAME:g} ms) "
                  f"{verdict(per_name, TARGET_MS_PER_NAME)}", flush=True)
    return 0 if all(reached) else 1


if __name__ == "__main__":
    sys.exit(main())
