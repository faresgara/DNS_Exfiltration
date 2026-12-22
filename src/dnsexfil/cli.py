"""Command-line interface with three sub-commands: live, pcap and train.

Phase 1: ``pcap`` decodes a capture and prints totals. ``live`` and ``train`` do nothing yet.
"""

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from dnsexfil.capture import CaptureError, read_pcap
from dnsexfil.decoder import decode_stream
from dnsexfil.records import DecodeStats

EXIT_OK = 0
EXIT_ERROR = 1
# A command that did nothing must not report success to a script that calls it.
EXIT_NOT_IMPLEMENTED = 1


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser with the live, pcap and train sub-commands."""
    parser = argparse.ArgumentParser(
        prog="dnsexfil",
        description="Passive detector of DNS tunnels, data exfiltration and DGA domains.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    live = subparsers.add_parser(
        "live",
        help="analyse DNS traffic captured live on a network interface",
        description="Analyse DNS traffic captured live on a network interface.",
    )
    live.add_argument("--interface", metavar="NAME", help="network interface to listen on")
    live.add_argument("--duration", type=int, metavar="SECONDS",
                      help="stop after this many seconds (default: until Ctrl+C)")

    pcap = subparsers.add_parser(
        "pcap",
        help="analyse DNS traffic from a PCAP file",
        description="Analyse DNS traffic from a PCAP file.",
    )
    pcap.add_argument("file", metavar="FILE", help="PCAP file to analyse")
    pcap.add_argument("--alerts", metavar="PATH", help="write JSON Lines alerts to this file")
    pcap.add_argument("--report", metavar="PATH", help="write the CSV report to this file")

    train = subparsers.add_parser(
        "train",
        help="train the domain name classifier",
        description="Train the domain name classifier.",
    )
    train.add_argument("--data", required=True, metavar="PATH", help="training CSV file")
    train.add_argument("--output", required=True, metavar="PATH",
                       help="where to save the trained model (.joblib)")

    return parser


def format_totals(file: str, stats: DecodeStats) -> str:
    """The summary printed at the end of the pcap command."""
    return "\n".join([
        f"File:           {file}",
        f"Packets read:   {stats.packets}",
        f"DNS queries:    {stats.queries}",
        f"DNS responses:  {stats.responses}",
        f"Skipped:        {stats.skipped} (malformed or incomplete DNS messages)",
        f"Ignored:        {stats.ignored} (not DNS, or TCP segments without data)",
    ])


def run_pcap(args: argparse.Namespace) -> int:
    """Decode every packet of a PCAP file and print the totals."""
    if args.alerts or args.report:
        print("note: --alerts and --report are not implemented yet", file=sys.stderr)
    stats = DecodeStats()
    try:
        for _event in decode_stream(read_pcap(Path(args.file)), stats):
            pass  # Phase 1 only counts; later phases analyse each event.
    except CaptureError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR
    print(format_totals(args.file, stats))
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return the exit code.

    ``argv`` defaults to the real command-line arguments; tests pass their own list.
    """
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    if args.command == "pcap":
        return run_pcap(args)
    print(f"{args.command}: not implemented yet", file=sys.stderr)
    return EXIT_NOT_IMPLEMENTED
