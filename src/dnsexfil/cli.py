"""Command-line interface with three sub-commands: live, pcap and train.

Phase 0: the sub-commands and their options exist, but none of them does any work yet.
"""

import argparse
import sys
from collections.abc import Sequence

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


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return the exit code.

    ``argv`` defaults to the real command-line arguments; tests pass their own list.
    """
    args = build_parser().parse_args(argv)
    print(f"{args.command}: not implemented yet", file=sys.stderr)
    return EXIT_NOT_IMPLEMENTED
