"""Command-line interface with three sub-commands: live, pcap and train.

Phase 5: ``pcap`` runs the full analysis without the classifier (rules-only mode): windows,
rules, score, JSON alerts and CSV report, then prints totals and the ranking of the machines.
With ``--verbose`` it also prints the indicators and verdicts of every window. ``live`` and
``train`` do nothing yet.
"""

import argparse
import logging
import sys
from collections.abc import Sequence
from contextlib import nullcontext
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path

from dnsexfil.alerts import AlertWriter, OutputError, prepare_output
from dnsexfil.capture import CaptureError, read_pcap
from dnsexfil.config import DEFAULT_CONFIG_PATH, ConfigError, load_config
from dnsexfil.decoder import decode_stream
from dnsexfil.pipeline import Pipeline
from dnsexfil.records import DecodeStats, GroupStats, Verdict, WindowResult
from dnsexfil.report import MachineSummary, write_report

logger = logging.getLogger(__name__)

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
                      help="print the indicators and verdicts of every time window")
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


def _where(parent_domain: str | None) -> str:
    """How a candidate is shown: its parent domain, or "(machine level)"."""
    if parent_domain is None:
        return "(machine level)"
    return _cut(parent_domain or "(none)", DOMAIN_WIDTH)


def format_verdicts(verdicts: list[Verdict]) -> str:
    """The triggered rules of a window, with their reasons and the resulting score."""
    lines = ["Triggered rules:"]
    hits = [verdict for verdict in verdicts if verdict.rules]
    if not hits:
        lines.append("  (none)")
    for verdict in hits:
        ids = " ".join(result.rule_id for result in verdict.rules)
        weights = sum(result.weight for result in verdict.rules)
        lines.append(f"  {verdict.machine:<16} {_where(verdict.parent_domain):<{DOMAIN_WIDTH}} "
                     f"{ids}  (weights {weights}) -> score {verdict.score}, {verdict.level}")
        lines.extend(f"      {result.rule_id}  {result.reason}" for result in verdict.rules)
    return "\n".join(lines)


def format_ranking(rows: list[MachineSummary]) -> str:
    """The final ranking of the machines, highest score first."""
    lines = [
        "Ranking (highest score first):",
        f"  {'Host':<16} {'Score':>5}  {'Level':<9} {'Alerts':>6}  Parent domain",
    ]
    for row in rows:
        where = "-" if row.max_score == 0 else _where(row.parent_domain)
        lines.append(f"  {row.host:<16} {row.max_score:>5}  {row.level:<9} "
                     f"{row.alerts:>6}  {where}")
    return "\n".join(lines)


def run_pcap(args: argparse.Namespace) -> int:
    """Analyse a PCAP file: windows, rules, score, alerts, report; then print a summary."""
    try:
        config = load_config(args.config)
        alerts_path = prepare_output(args.alerts) if args.alerts else None
        report_path = prepare_output(args.report) if args.report else None
        packets = read_pcap(Path(args.file))
    except (ConfigError, OutputError, CaptureError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR
    logger.warning("No classifier model loaded: rules-only mode, scores cannot exceed %d.",
                   config.score.rule_points_cap)

    def show(window: WindowResult, verdicts: list[Verdict]) -> None:
        print(format_window(window))
        print(format_verdicts(verdicts) + "\n")

    stats = DecodeStats()
    try:
        with AlertWriter(alerts_path) if alerts_path else nullcontext() as writer:
            pipeline = Pipeline(config, writer, show if args.verbose else None)
            for event in decode_stream(packets, stats):
                pipeline.process(event)
            rows = pipeline.finish()
            alerts_written = writer.count if writer else 0
        if report_path:
            write_report(report_path, rows)
    except (CaptureError, OutputError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR

    print(format_totals(args.file, stats))
    if args.verbose:
        print(f"Windows:        {pipeline.windows} of {config.window_seconds:g} s "
              f"({pipeline.late_events} late events skipped)")
    print("\n" + format_ranking(rows))
    if alerts_path:
        print(f"\nAlerts written: {alerts_written} to {alerts_path}")
    if report_path:
        print(f"Report written: {report_path}")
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
