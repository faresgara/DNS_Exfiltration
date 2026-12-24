"""The analysis chain, shared by live and PCAP modes:

    events -> time windows -> rules + classifier -> score -> alerts (at once) + ranking (at the end)

Only the packet source differs between the two modes (capture.py); everything after the
decoder goes through this module, so the analysis logic exists once.
"""

from collections.abc import Callable, Sequence
from typing import TYPE_CHECKING

from dnsexfil.alerts import AlertWriter
from dnsexfil.features import WindowAggregator
from dnsexfil.records import Config, DnsEvent, ModelResult, Verdict, WindowResult
from dnsexfil.report import MachineSummary, Ranking
from dnsexfil.rules import evaluate_group, evaluate_machine
from dnsexfil.scoring import is_alert, make_verdict

if TYPE_CHECKING:  # importing it for real would load scikit-learn even in rules-only mode
    from dnsexfil.classifier import DomainClassifier

WindowCallback = Callable[[WindowResult, list[Verdict]], None]


def classify_names(names: set[str], model: "DomainClassifier",
                   malicious_probability: float) -> dict[str, str | None]:
    """The kind of threat of each name, "tunnel" or "dga", or None when it is not malicious.

    A name is malicious when P(tunnel) + P(dga) reaches the limit: a name that hesitates
    between the two threats is still a threat.
    """
    ordered = sorted(names)
    kinds: dict[str, str | None] = {}
    for name, (_, tunnel, dga) in zip(ordered, model.predict_proba(ordered).tolist()):
        malicious = tunnel + dga >= malicious_probability
        kinds[name] = ("tunnel" if tunnel >= dga else "dga") if malicious else None
    return kinds


def summarise_names(names: Sequence[str], kinds: dict[str, str | None],
                    malicious_probability: float) -> ModelResult:
    """Turn the classification of a candidate's names into a share and a reason."""
    found = [kinds[name] for name in names if kinds[name] is not None]
    if not found:
        return ModelResult(malicious_share=0.0, distinct_names=len(names), reason=None)
    main_kind = max(("tunnel", "dga"), key=found.count)
    share = len(found) / len(names)
    return ModelResult(
        malicious_share=share, distinct_names=len(names),
        reason=f"{share:.0%} of {len(names)} distinct names classified as malicious, "
               f"mainly {main_kind} (probability limit {malicious_probability:.0%})")


def judge_window(window: WindowResult, config: Config,
                 model: "DomainClassifier | None" = None) -> list[Verdict]:
    """Score every candidate of a window: each (machine, domain) group, then each machine.

    A group is judged on the names it queried, a machine on its names answered NXDOMAIN.
    Without a model (rules-only mode), the rules alone give the score.
    """
    limit = config.score.malicious_probability
    kinds: dict[str, str | None] = {}
    if model is not None:
        # One batch for the whole window: much faster than one call per group.
        names = {name for group in window.groups for name in group.names}
        names.update(name for machine in window.machines for name in machine.nxdomain_names)
        kinds = classify_names(names, model, limit)

    def ask_model(names: Sequence[str]) -> ModelResult | None:
        return None if model is None else summarise_names(names, kinds, limit)

    verdicts = []
    for group in window.groups:
        verdicts.append(make_verdict(
            window.start, window.end, group.machine, group.registered_domain,
            evaluate_group(group, config), ask_model(group.names), config.score))
    for machine in window.machines:
        verdicts.append(make_verdict(
            window.start, window.end, machine.machine, None,
            evaluate_machine(machine, config), ask_model(machine.nxdomain_names),
            config.score))
    return verdicts


class Pipeline:
    """Feed DNS events in with ``process``; call ``finish`` at the end for the ranking.

    Live mode also calls ``check_clock`` when no packet is waiting.
    """

    def __init__(self, config: Config, alert_writer: AlertWriter | None = None,
                 on_window: WindowCallback | None = None,
                 model: "DomainClassifier | None" = None) -> None:
        self.config = config
        self.model = model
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
        verdicts = judge_window(window, self.config, self.model)
        self._ranking.add_window(window, verdicts)
        if self._alert_writer is not None:
            for verdict in verdicts:
                if is_alert(verdict):
                    self._alert_writer.write(verdict)
        if self._on_window is not None:
            self._on_window(window, verdicts)
