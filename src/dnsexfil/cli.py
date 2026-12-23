"""Command-line interface with three sub-commands: live, pcap and train.

Phase 4: ``pcap`` decodes a capture, measures each time window, applies the threshold rules
and prints totals; with ``--verbose`` it also prints the indicators and the triggered rules of
every window. ``live`` and ``train`` do nothing yet.
"""

import argparse
import logging
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path

from dnsexfil.capture import CaptureError, read_pcap
from dnsexfil.config import DEFAULT_CONFIG_PATH, ConfigError, load_config
from dnsexfil.decoder import decode_stream
from dnsexfil.features import WindowAggregator
from dnsexfil.records import Config, DecodeStats, GroupStats, RuleResult, WindowResult
from dnsexfil.rules import evaluate_group, evaluate_machine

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
    pcap.add_argument("--verbose", action="store_true",
                      help="print the indicators and triggered rules of every time window")
    pcap.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, metavar="PATH",
                      help=f"rules file (default: {DEFAULT_CONFIG_PATH.as_posix()})")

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


GROUPS_SHOWN_PER_MACHINE = 5
DOMAIN_WIDTH = 28


def _clock(timestamp: float) -> str:
    """A packet timestamp as a readable UTC time."""
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _cut(text: str, width: int) -> str:
    """Shorten a text to ``width`` characters, so long domains do not break the table."""
    return text if len(text) <= width else text[:width - 3] + "..."


def _group_line(group: GroupStats) -> str:
    domain = _cut(group.registered_domain or "(none)", DOMAIN_WIDTH)
    return (f"  {group.machine:<16} {domain:<{DOMAIN_WIDTH}} {group.queries:>7} "
            f"{group.queries_per_minute:>7.1f} {group.unique_subdomains:>10} "
            f"{group.txt_null_share:>8.0%} {group.mean_entropy:>8.2f} "
            f"{group.mean_subdomain_length:>8.1f}")


def format_window(window: WindowResult) -> str:
    """The indicators of one window, as two tables: groups, then machines.

    Each machine shows its busiest groups only; the others are summed up in one line.
    """
    lines = [
        f"=== Window {_clock(window.start)} to {_clock(window.end)[11:]} UTC ===",
        "Groups (machine, parent domain):",
        f"  {'Machine':<16} {'Parent domain':<{DOMAIN_WIDTH}} {'Queries':>7} {'Q/min':>7} "
        f"{'Unique sub':>10} {'TXT+NULL':>8} {'Entropy':>8} {'Sub len':>8}",
    ]
    for machine, machine_groups in groupby(window.groups, key=lambda group: group.machine):
        busiest = sorted(machine_groups, key=lambda group: -group.queries)
        lines.extend(_group_line(group) for group in busiest[:GROUPS_SHOWN_PER_MACHINE])
        hidden = busiest[GROUPS_SHOWN_PER_MACHINE:]
        if hidden:
            lines.append(f"  {machine:<16} ... {len(hidden)} more groups, "
                         f"{sum(group.queries for group in hidden)} queries")
    lines += [
        "Machines:",
        f"  {'Machine':<16} {'Responses':>9} {'NXDOMAIN':>8} {'NX domains':>10}",
    ]
    lines.extend(f"  {m.machine:<16} {m.responses:>9} {m.nxdomain_rate:>8.0%} "
                 f"{m.nxdomain_domains:>10}" for m in window.machines)
    return "\n".join(lines)


def triggered_rules(window: WindowResult,
                    config: Config) -> list[tuple[str, str | None, list[RuleResult]]]:
    """(machine, parent domain or None for machine level, rules) for every hit in a window."""
    hits: list[tuple[str, str | None, list[RuleResult]]] = []
    for group in window.groups:
        results = evaluate_group(group, config)
        if results:
            hits.append((group.machine, group.registered_domain, results))
    for machine in window.machines:
        results = evaluate_machine(machine, config)
        if results:
            hits.append((machine.machine, None, results))
    return hits


def format_rules(hits: list[tuple[str, str | None, list[RuleResult]]]) -> str:
    """The triggered rules of a window, with their reasons."""
    lines = ["Triggered rules:"]
    if not hits:
        lines.append("  (none)")
    for machine, domain, results in hits:
        where = "(machine level)" if domain is None else _cut(domain or "(none)", DOMAIN_WIDTH)
        ids = " ".join(result.rule_id for result in results)
        weights = sum(result.weight for result in results)
        lines.append(f"  {machine:<16} {where:<{DOMAIN_WIDTH}} {ids}  (weights {weights})")
        lines.extend(f"      {result.rule_id}  {result.reason}" for result in results)
    return "\n".join(lines)


def run_pcap(args: argparse.Namespace) -> int:
    """Decode a PCAP file, measure each window, apply the rules and print the totals."""
    try:
        config = load_config(args.config)
    except ConfigError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR
    if args.alerts or args.report:
        print("note: --alerts and --report are not implemented yet", file=sys.stderr)
    stats = DecodeStats()
    aggregator = WindowAggregator(config.window_seconds)
    windows = 0

    def show(window: WindowResult) -> None:
        if args.verbose:
            print(format_window(window))
            print(format_rules(triggered_rules(window, config)) + "\n")

    try:
        for event in decode_stream(read_pcap(Path(args.file)), stats):
            for window in aggregator.add(event):
                windows += 1
                show(window)
    except CaptureError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR
    for window in aggregator.flush():
        windows += 1
        show(window)
    print(format_totals(args.file, stats))
    if args.verbose:
        print(f"Windows:        {windows} of {aggregator.window_seconds:g} s "
              f"({aggregator.late_events} late events skipped)")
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
