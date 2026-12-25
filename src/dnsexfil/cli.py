"""Command-line interface with three sub-commands: live, pcap and train.

``pcap`` and ``live`` run the same analysis: windows, rules, score, JSON alerts and CSV report,
then totals and the ranking of the machines. Only the packet source differs. ``--model`` adds the
classifier; without it, the rules work alone. With ``--verbose`` they also print the indicators
and verdicts of every window. ``train`` trains the domain name classifier.
The analysis itself is in analysis.py, shared with the graphical interface.
"""

import argparse
import json
import logging
import signal
import sys
import threading
from collections.abc import Callable, Iterable, Sequence
from contextlib import nullcontext
from dataclasses import asdict
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path
from typing import TYPE_CHECKING

from scapy.interfaces import NetworkInterface
from scapy.packet import Packet

from dnsexfil.alerts import AlertWriter, OutputError, open_output, prepare_output
from dnsexfil.analysis import RULES_ONLY_WARNING, analyse_packets, describe_problems
from dnsexfil.capture import (CaptureError, LiveCapture, find_interface, list_interfaces,
                              open_interface, read_pcap)
from dnsexfil.config import DEFAULT_CONFIG_PATH, ConfigError, load_config
from dnsexfil.pipeline import WindowCallback
from dnsexfil.records import DecodeStats, GroupStats, Verdict, WindowResult
from dnsexfil.report import MachineSummary, write_report
from dnsexfil.scoring import is_alert

if TYPE_CHECKING:
    from dnsexfil.classifier import DomainClassifier, Metrics

logger = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_INTERRUPTED = 130  # the usual code of a program stopped with Ctrl+C


def _positive_seconds(text: str) -> int:
    """Validate --duration."""
    try:
        seconds = int(text)
    except ValueError:
        seconds = 0
    if seconds <= 0:
        raise argparse.ArgumentTypeError(f"must be a whole number above 0, got {text!r}")
    return seconds


def _path(text: str) -> Path:
    """Validate a path given on the command line. An empty one often hides a script mistake."""
    if not text.strip():
        raise argparse.ArgumentTypeError("the path is empty")
    return Path(text)


def _add_analysis_options(parser: argparse.ArgumentParser) -> None:
    """The options shared by pcap and live."""
    parser.add_argument("--model", type=_path, metavar="PATH",
                        help="classifier trained by the train command (.joblib); only use a "
                             "file you trust. Without it: rules-only mode")
    parser.add_argument("--alerts", type=_path, metavar="PATH",
                        help="write JSON Lines alerts to this file")
    parser.add_argument("--report", type=_path, metavar="PATH",
                        help="write the CSV report to this file")
    parser.add_argument("--verbose", action="store_true",
                        help="print the indicators and verdicts of every time window")
    parser.add_argument("--config", type=_path, default=DEFAULT_CONFIG_PATH, metavar="PATH",
                        help=f"rules file (default: {DEFAULT_CONFIG_PATH.as_posix()})")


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
    source = live.add_mutually_exclusive_group(required=True)
    source.add_argument("--interface", metavar="NAME", help="network interface to listen on")
    source.add_argument("--list-interfaces", action="store_true",
                        help="print the available network interfaces and exit")
    live.add_argument("--duration", type=_positive_seconds, metavar="SECONDS",
                      help="stop after this many seconds (default: until Ctrl+C)")
    _add_analysis_options(live)

    pcap = subparsers.add_parser(
        "pcap",
        help="analyse DNS traffic from a PCAP file",
        description="Analyse DNS traffic from a PCAP file.",
    )
    pcap.add_argument("file", type=_path, metavar="FILE", help="PCAP file to analyse")
    _add_analysis_options(pcap)

    train = subparsers.add_parser(
        "train",
        help="train the domain name classifier",
        description="Train the domain name classifier.",
    )
    train.add_argument("--data", type=_path, required=True, metavar="PATH",
                       help="training CSV file")
    train.add_argument("--output", type=_path, required=True, metavar="PATH",
                       help="where to save the trained model (.joblib)")
    train.add_argument("--validation", type=_path, metavar="PATH",
                       help="CSV file used to measure the model "
                            "(default: validation.csv next to the training file)")

    return parser


def format_interfaces(interfaces: list[NetworkInterface]) -> str:
    """The table printed by --list-interfaces."""
    if not interfaces:
        return "No network interface found."
    width = max(len(interface.name) for interface in interfaces)
    return "\n".join(["Interfaces (use the name with --interface):"] + [
        f"  {interface.name:<{width}}  {interface.ip or '-':<15}  {interface.description}"
        for interface in interfaces])


def format_totals(source: str, stats: DecodeStats) -> str:
    """The summary printed at the end of the analysis. ``source`` is its first line."""
    return "\n".join([
        source,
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
    """Shorten a domain to ``width`` characters, so long ones do not break the table.

    Bytes outside printable ASCII are escaped: the names come from the network, and an
    attacker could otherwise send control characters to the terminal, or a character that it
    cannot display, which would stop the program.
    """
    text = "".join(char if " " <= char <= "~" else f"\\x{ord(char):02x}" for char in text)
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
    """The triggered rules of a window, with their reasons and the resulting score.

    A candidate without rules is shown only if the classifier alone raised an alert: a DGA
    machine has many domains with a single strange name each.
    """
    lines = ["Triggered rules:"]
    hits = [verdict for verdict in verdicts if verdict.rules or is_alert(verdict)]
    if not hits:
        lines.append("  (none)")
    for verdict in hits:
        ids = " ".join(result.rule_id for result in verdict.rules) or "no rule"
        weights = sum(result.weight for result in verdict.rules)
        model = f" + model {verdict.model_points:.1f}" if verdict.model_points else ""
        lines.append(f"  {verdict.machine:<16} {_where(verdict.parent_domain):<{DOMAIN_WIDTH}} "
                     f"{ids}  (weights {weights}){model} -> score {verdict.score}, {verdict.level}")
        lines.extend(f"      {result.rule_id}  {result.reason}" for result in verdict.rules)
        lines.extend(f"      AI  {reason}" for reason in verdict.reasons[len(verdict.rules):])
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


def format_alert_line(verdict: Verdict) -> str:
    """One alert as a short line for the terminal, shown as soon as it is raised."""
    return (f"ALERT {_clock(verdict.window_end)} UTC  {verdict.machine}  "
            f"{_where(verdict.parent_domain)}  score {verdict.score}, {verdict.level}")


def _show_window(window: WindowResult, verdicts: list[Verdict]) -> None:
    """Print one analysed window (--verbose)."""
    print(format_window(window))
    print(format_verdicts(verdicts) + "\n", flush=True)


def _show_alerts(window: WindowResult, verdicts: list[Verdict]) -> None:
    """Print only the alerts of a window (live mode without --verbose)."""
    for verdict in verdicts:
        if is_alert(verdict):
            print(format_alert_line(verdict), flush=True)


def _load_classifier(path: Path) -> "DomainClassifier":
    """Load the file given to --model."""
    # Imported here: scikit-learn is slow to load, and rules-only mode does not need it.
    from dnsexfil.classifier import ModelError, load_model

    try:
        return load_model(path)
    except ModelError as error:
        raise ConfigError(str(error)) from error


def _check_output_paths(args: argparse.Namespace) -> None:
    """Refuse an output path that would replace a file used by the same command."""
    used = {path.resolve(): name for name, path in (
        ("the capture", getattr(args, "file", None)), ("the rules file", args.config),
        ("the model", args.model)) if path is not None}
    for option, path in (("--alerts", args.alerts), ("--report", args.report)):
        if path is None:
            continue
        if path.resolve() in used:
            raise OutputError(f"{option} would overwrite {used[path.resolve()]}: {path}")
        used[path.resolve()] = "the alerts"


def _analyse(args: argparse.Namespace, source: str,
             open_packets: Callable[[], Iterable[Packet | None]],
             on_window: WindowCallback | None) -> None:
    """Shared by pcap and live: analyse a packet source, write the files, print the summary.

    ``open_packets`` is called once the configuration, model and output paths are valid,
    so a live capture never starts for nothing.
    """
    _check_output_paths(args)
    config = load_config(args.config)
    alerts_path = prepare_output(args.alerts) if args.alerts else None
    report_path = prepare_output(args.report) if args.report else None
    model = _load_classifier(args.model) if args.model else None
    packets = open_packets()
    if model is None:
        logger.warning(RULES_ONLY_WARNING.format(cap=config.score.rule_points_cap))

    with AlertWriter(alerts_path) if alerts_path else nullcontext() as writer:
        result = analyse_packets(packets, config, writer, on_window, model=model)
    if report_path:
        write_report(report_path, result.rows)

    print(format_totals(source, result.stats))
    if args.verbose:
        print(f"Windows:        {result.windows} of {config.window_seconds:g} s "
              f"({result.late_events} late events skipped)")
    print("\n" + format_ranking(result.rows))
    if alerts_path:
        print(f"\nAlerts written: {len(result.alerts)} to {alerts_path}")
    if report_path:
        print(f"Report written: {report_path}")
    for problem in describe_problems(result):
        logger.warning(problem)


def run_pcap(args: argparse.Namespace) -> int:
    """Analyse a PCAP file: windows, rules, score, alerts, report; then print a summary."""
    _analyse(args, f"File:           {args.file}", lambda: read_pcap(args.file),
             _show_window if args.verbose else None)
    return EXIT_OK


def run_live(args: argparse.Namespace) -> int:
    """Analyse the traffic of a network interface until --duration or Ctrl+C."""
    if args.list_interfaces:
        print(format_interfaces(list_interfaces()))
        return EXIT_OK

    interface = find_interface(args.interface)
    stop = threading.Event()
    captures: list[LiveCapture] = []

    def start_capture() -> Iterable[Packet | None]:
        capture = LiveCapture(open_interface(interface), stop, args.duration)
        captures.append(capture)
        print(f"Listening on {interface.name} (Ctrl+C to stop)", flush=True)
        return capture.packets()

    # By default Ctrl+C raises an exception at a random point of the analysis. Here it only
    # sets a flag: the capture ends normally, and the report is still written.
    previous = signal.signal(signal.SIGINT, lambda signum, frame: stop.set())
    try:
        _analyse(args, f"Interface:      {interface.name}", start_capture,
                 _show_window if args.verbose else _show_alerts)
    finally:
        signal.signal(signal.SIGINT, previous)

    [capture] = captures
    if capture.dropped:
        logger.warning("%d packets were lost: they arrived faster than the analysis",
                       capture.dropped)
    if capture.failed:
        raise CaptureError(f"The capture on {interface.name} stopped unexpectedly. "
                           "The results cover only the traffic before that")
    return EXIT_OK


def format_metrics(metrics: "Metrics") -> str:
    """Precision, recall, F1 and confusion matrix, as printed after a training."""
    classes = list(metrics.precision)
    lines = [f"Accuracy:       {metrics.accuracy:.2%} of {metrics.names} names", "",
             f"  {'Class':<8} {'Precision':>9} {'Recall':>8} {'F1':>8}"]
    lines += [f"  {label:<8} {metrics.precision[label]:>9.2%} {metrics.recall[label]:>8.2%} "
              f"{metrics.f1[label]:>8.2%}" for label in classes]
    lines += ["", "Confusion matrix (rows: true class, columns: predicted class):",
              f"  {'':<8} " + " ".join(f"{label:>8}" for label in classes)]
    lines += [f"  {label:<8} " + " ".join(f"{count:>8}" for count in row)
              for label, row in zip(classes, metrics.confusion)]
    return "\n".join(lines)


def run_train(args: argparse.Namespace) -> int:
    """Train the classifier, measure it on the validation set and save it."""
    # Imported here: scikit-learn is slow to load, and pcap and live must start fast.
    from dnsexfil import classifier

    data = args.data
    validation = args.validation or data.with_name("validation.csv")
    try:
        # Also protects the dataset: "--output train.csv" by mistake would replace it.
        if args.output.suffix != ".joblib":
            raise classifier.ModelError(f"The model file must end with .joblib: {args.output}")
        output = prepare_output(args.output)
        names, labels = classifier.read_dataset(data)
        # Read before the training, so that a wrong path is reported at once.
        validation_set = classifier.read_dataset(validation)
        if not validation_set[0]:
            raise classifier.DatasetError(f"The validation file is empty: {validation}")
        model = classifier.train(names, labels)
        model.metrics = classifier.evaluate(model, *validation_set)
        classifier.save_model(model, output)
        metrics_path = output.with_suffix(".metrics.json")
        with open_output(metrics_path) as file:
            json.dump({"training_file": data.name, "training_names": model.training_names,
                       "versions": model.versions, "validation_file": validation.name,
                       "validation": asdict(model.metrics)}, file, indent=2)
            file.write("\n")
    except (classifier.DatasetError, classifier.ModelError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Trained on:     {model.training_names} names ({data})")
    print(f"Validated on:   {validation}")
    print(format_metrics(model.metrics))
    print(f"\nModel saved:    {output}\nMetrics saved:  {metrics_path}")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line and return the exit code.

    ``argv`` defaults to the real command-line arguments; tests pass their own list.
    """
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s: %(message)s")
    # A redirected output may not support every character of a file name: escape, do not crash.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    commands = {"pcap": run_pcap, "live": run_live, "train": run_train}
    try:
        return commands[args.command](args)
    except (ConfigError, OutputError, CaptureError) as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_ERROR
    except OSError as error:  # for example, a full disk while writing the alerts
        print(f"error: {error.strerror or error}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("Interrupted: the analysis is not complete.", file=sys.stderr)
        return EXIT_INTERRUPTED
