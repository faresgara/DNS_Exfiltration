"""The analysis chain, shared by live and PCAP modes:

    events -> time windows -> rules -> score -> alerts (at once) + ranking (at the end)

Only the packet source differs between the two modes (capture.py); everything after the
decoder goes through this module, so the analysis logic exists once.
"""

from collections.abc import Callable

from dnsexfil.alerts import AlertWriter
from dnsexfil.features import WindowAggregator
from dnsexfil.records import Config, DnsEvent, Verdict, WindowResult
from dnsexfil.report import MachineSummary, Ranking
from dnsexfil.rules import evaluate_group, evaluate_machine
from dnsexfil.scoring import is_alert, make_verdict

WindowCallback = Callable[[WindowResult, list[Verdict]], None]


def judge_window(window: WindowResult, config: Config) -> list[Verdict]:
    """Score every candidate of a window: each (machine, domain) group, then each machine.

    Rules-only mode: the model part is 0 (malicious share 0). Phase 9 adds the classifier.
    """
    verdicts = []
    for group in window.groups:
        verdicts.append(make_verdict(
            window.start, window.end, group.machine, group.registered_domain,
            evaluate_group(group, config), malicious_share=0.0,
            distinct_names=len(group.names), settings=config.score))
    for machine in window.machines:
        verdicts.append(make_verdict(
            window.start, window.end, machine.machine, None,
            evaluate_machine(machine, config), malicious_share=0.0,
            distinct_names=len(machine.nxdomain_names), settings=config.score))
    return verdicts


class Pipeline:
    """Feed DNS events in with ``process``; call ``finish`` at the end for the ranking.

    Live mode also calls ``check_clock`` when no packet is waiting.
    """

    def __init__(self, config: Config, alert_writer: AlertWriter | None = None,
                 on_window: WindowCallback | None = None) -> None:
        self.config = config
        self.windows = 0
        self._aggregator = WindowAggregator(config.window_seconds)
        self._alert_writer = alert_writer
        self._on_window = on_window
        self._ranking = Ranking()

    @property
    def late_events(self) -> int:
        """Events skipped because their window was already closed."""
        return self._aggregator.late_events

    def process(self, event: DnsEvent) -> None:
        """Add one event; analyse the windows it closes."""
        for window in self._aggregator.add(event):
            self._analyse(window)

    def check_clock(self, now: float) -> None:
        """Live mode: analyse the open window if it is over, even without a new packet."""
        for window in self._aggregator.close_ended(now):
            self._analyse(window)

    def finish(self) -> list[MachineSummary]:
        """Analyse the last window and return every machine, highest score first."""
        for window in self._aggregator.flush():
            self._analyse(window)
        return self._ranking.rows()

    def _analyse(self, window: WindowResult) -> None:
        self.windows += 1
        verdicts = judge_window(window, self.config)
        self._ranking.add_window(window, verdicts)
        if self._alert_writer is not None:
            for verdict in verdicts:
                if is_alert(verdict):
                    self._alert_writer.write(verdict)
        if self._on_window is not None:
            self._on_window(window, verdicts)
