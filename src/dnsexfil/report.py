"""CSV summary report (BF9): one line per machine, highest score first."""

import csv
import io
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from dnsexfil.alerts import OutputError, iso_time, open_output
from dnsexfil.records import Verdict, WindowResult
from dnsexfil.scoring import NORMAL, is_alert

COLUMNS = ["host", "max_score", "level", "parent_domain", "alerts", "windows",
           "first_alert", "last_alert"]


@dataclass
class MachineSummary:
    """A machine's worst moment over the whole analysis."""

    host: str
    max_score: int = 0
    level: str = NORMAL
    parent_domain: str | None = None  # where the highest score came from; None = machine level
    alerts: int = 0
    windows: int = 0  # windows in which the machine was seen
    first_alert: float | None = None  # window end of the first alert
    last_alert: float | None = None


class Ranking:
    """Keeps, for every machine, its highest score and its alert counts."""

    def __init__(self) -> None:
        self._machines: dict[str, MachineSummary] = {}

    def add_window(self, window: WindowResult, verdicts: Iterable[Verdict]) -> None:
        """Take one window's verdicts into account."""
        for machine in window.machines:  # every machine seen in the window
            self._summary(machine.machine).windows += 1
        for verdict in verdicts:
            summary = self._summary(verdict.machine)
            if verdict.score > summary.max_score:
                summary.max_score = verdict.score
                summary.level = verdict.level
                summary.parent_domain = verdict.parent_domain
            if is_alert(verdict):
                summary.alerts += 1
                if summary.first_alert is None:
                    summary.first_alert = verdict.window_end
                summary.last_alert = verdict.window_end

    def rows(self) -> list[MachineSummary]:
        """All machines, highest score first; equal scores sorted by IP address."""
        return sorted(self._machines.values(), key=_rank_key)

    def _summary(self, host: str) -> MachineSummary:
        return self._machines.setdefault(host, MachineSummary(host=host))


def _rank_key(summary: MachineSummary) -> tuple[int, int, int]:
    address = ipaddress.ip_address(summary.host)
    # IPv4 and IPv6 addresses cannot be compared directly, so the version comes first.
    return (-summary.max_score, address.version, int(address))


def report_row(summary: MachineSummary) -> dict[str, object]:
    """One CSV line."""
    return {
        "host": summary.host,
        "max_score": summary.max_score,
        "level": summary.level,
        "parent_domain": summary.parent_domain or "",
        "alerts": summary.alerts,
        "windows": summary.windows,
        "first_alert": "" if summary.first_alert is None else iso_time(summary.first_alert),
        "last_alert": "" if summary.last_alert is None else iso_time(summary.last_alert),
    }


def report_csv_text(rows: Iterable[MachineSummary]) -> str:
    """The whole CSV report as text: what ``write_report`` puts in the file, byte for byte."""
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS)
    writer.writeheader()
    writer.writerows(report_row(summary) for summary in rows)
    return buffer.getvalue()


def write_report(path: Path, rows: Iterable[MachineSummary]) -> None:
    """Write the CSV report (an existing file is replaced)."""
    text = report_csv_text(rows)
    with open_output(path) as file:
        try:
            file.write(text)
        except OSError as error:
            raise OutputError(f"Cannot write {path}: {error.strerror}") from error
