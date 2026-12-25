"""Run a whole analysis and keep its results in memory.

The command line and the graphical interface both call ``analyse_packets``, so they cannot give
different results. Live mode calls it too, with a packet source that never ends by itself.
"""

import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from scapy.packet import Packet

from dnsexfil.alerts import AlertWriter
from dnsexfil.capture import CaptureError, read_pcap
from dnsexfil.decoder import decode_stream
from dnsexfil.pipeline import Pipeline, WindowCallback
from dnsexfil.records import Config, DecodeStats, Verdict, WindowResult
from dnsexfil.report import MachineSummary
from dnsexfil.scoring import is_alert

if TYPE_CHECKING:
    from dnsexfil.classifier import DomainClassifier

RULES_ONLY_WARNING = "No classifier model loaded: rules-only mode, scores cannot exceed {cap}."
# A few messages just around a window change are normal; above this share, results are not
# reliable any more.
LATE_SHARE_WARNING = 0.01
MAX_CAPTURE_BYTES = 200 * 1024 * 1024  # same limit as the upload widget of the interface


@dataclass(frozen=True, slots=True)
class TimelinePoint:
    """The highest score of one machine in one window."""

    window_end: float
    host: str
    score: int


@dataclass
class AnalysisResult:
    """Everything an analysis produced: totals, ranking, alerts and scores over time."""

    stats: DecodeStats
    rows: list[MachineSummary]
    alerts: list[Verdict] = field(default_factory=list)
    timeline: list[TimelinePoint] = field(default_factory=list)
    windows: int = 0
    late_events: int = 0
    damaged_after: int | None = None  # complete packets before the damage of a file


def machine_scores(verdicts: Iterable[Verdict]) -> dict[str, int]:
    """The highest score of each machine among one window's verdicts."""
    best: dict[str, int] = {}
    for verdict in verdicts:
        best[verdict.machine] = max(best.get(verdict.machine, 0), verdict.score)
    return best


def analyse_packets(packets: Iterable[Packet | None], config: Config,
                    alert_writer: AlertWriter | None = None,
                    on_window: WindowCallback | None = None,
                    clock: Callable[[], float] = time.time,
                    model: "DomainClassifier | None" = None) -> AnalysisResult:
    """Decode the packets, analyse them window by window and return all the results.

    ``alert_writer`` also writes each alert to a file as soon as its window closes;
    ``on_window`` is called after each window (the CLI uses it for ``--verbose``).
    ``clock`` is read only when the source yields None, which a PCAP file never does: the
    result of a PCAP does not depend on today's date. Tests pass a fake clock.
    Without a ``model``, the analysis uses the rules only.
    """
    stats = DecodeStats()
    alerts: list[Verdict] = []
    timeline: list[TimelinePoint] = []

    def collect(window: WindowResult, verdicts: list[Verdict]) -> None:
        alerts.extend(verdict for verdict in verdicts if is_alert(verdict))
        timeline.extend(TimelinePoint(window.end, host, score)
                        for host, score in machine_scores(verdicts).items())
        if on_window is not None:
            on_window(window, verdicts)

    pipeline = Pipeline(config, alert_writer, collect, model)
    for event in decode_stream(packets, stats):
        if event is None:
            pipeline.check_clock(clock())
        else:
            pipeline.process(event)
    rows = pipeline.finish()
    return AnalysisResult(stats=stats, rows=rows, alerts=alerts, timeline=timeline,
                          windows=pipeline.windows, late_events=pipeline.late_events,
                          damaged_after=getattr(packets, "damaged_after", None))


def describe_problems(result: AnalysisResult) -> list[str]:
    """What the user must know before trusting the result, as readable sentences.

    None of these stops the analysis, but silence would look like "nothing suspicious".
    """
    stats, problems = result.stats, []
    if result.damaged_after is not None:
        problems.append(f"The file is damaged or cut after packet {result.damaged_after}: "
                        "the results only cover the traffic before that.")
    messages = stats.queries + stats.responses
    if stats.packets == 0:
        problems.append("No packet to analyse.")
    elif messages == 0 and stats.skipped:
        problems.append(f"No readable DNS message: all {stats.skipped} are malformed or "
                        "incomplete.")
    elif messages == 0:
        problems.append(f"No DNS traffic found: none of the {stats.packets} packets uses "
                        "port 53. Encrypted DNS (DoH, DoT) cannot be analysed.")
    elif result.late_events / messages >= LATE_SHARE_WARNING:
        problems.append(f"{result.late_events / messages:.0%} of the DNS messages were skipped "
                        "because the packets are not in time order: the results are not "
                        "reliable. Sort the file first with Wireshark's tool: "
                        "reordercap input.pcap sorted.pcap")
    return problems


def analyse_capture_bytes(content: bytes, config: Config, name: str,
                          model: "DomainClassifier | None" = None) -> AnalysisResult:
    """Analyse a capture received as bytes, for example a file uploaded in the interface.

    Scapy reads files, so the bytes go to a private temporary folder that is deleted
    afterwards. The temporary file has a fixed name: the user's file name is only used in
    messages, never as a path. ``read_pcap`` still checks that the content is a capture.
    """
    if not content:
        raise CaptureError(f"The file is empty: {name}")
    if len(content) > MAX_CAPTURE_BYTES:
        raise CaptureError(f"The file is too large: {name} "
                           f"({len(content) // (1024 * 1024)} MB, limit "
                           f"{MAX_CAPTURE_BYTES // (1024 * 1024)} MB)")
    # ignore_cleanup_errors: on Windows a file still open cannot be deleted; that must not
    # hide the analysis result. The folder is in the system's temporary directory anyway.
    with tempfile.TemporaryDirectory(prefix="dnsexfil-", ignore_cleanup_errors=True) as folder:
        path = Path(folder) / "capture.pcap"
        path.write_bytes(content)
        try:
            packets = read_pcap(path)
        except CaptureError as error:
            # The temporary path means nothing to the user: name their own file instead.
            raise CaptureError(str(error).replace(str(path), name)) from error
        try:
            return analyse_packets(packets, config, model=model)
        finally:
            packets.close()  # closes the file before the folder is deleted
