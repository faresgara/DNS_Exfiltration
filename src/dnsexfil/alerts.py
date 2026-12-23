"""JSON alerts (BF8), in JSON Lines format: one complete JSON object per line.

Each line is written and flushed as soon as its window closes, so another tool can read the
alerts while the capture is still running (live mode).
"""

import json
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from types import TracebackType
from typing import TextIO

from dnsexfil.records import Verdict


class OutputError(Exception):
    """An output file that cannot be written. The message is shown to the user as is."""


def iso_time(timestamp: float) -> str:
    """A timestamp in ISO 8601 with its UTC offset, e.g. 2026-01-15T10:01:00+00:00."""
    return datetime.fromtimestamp(timestamp, timezone.utc).isoformat()


def prepare_output(path: Path) -> Path:
    """Check that ``path`` can be used as an output file, creating its folder if needed."""
    path = Path(path)
    if path.is_dir():
        raise OutputError(f"Output path is a folder, not a file: {path}")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        raise OutputError(f"Cannot create the folder of {path}: {error.strerror}") from error
    return path


def open_output(path: Path) -> TextIO:
    """Open an output file for writing (an existing file is replaced)."""
    path = prepare_output(path)
    try:
        return path.open("w", encoding="utf-8", newline="")
    except OSError as error:
        raise OutputError(f"Cannot write {path}: {error.strerror}") from error


def alert_record(verdict: Verdict) -> dict[str, object]:
    """The JSON object of an alert.

    ``timestamp`` is the end of the window: the moment the alert can be raised.
    ``parent_domain`` is None (JSON null) for a machine-level alert.
    """
    return {
        "timestamp": iso_time(verdict.window_end),
        "host": verdict.machine,
        "parent_domain": verdict.parent_domain,
        "score": verdict.score,
        "level": verdict.level,
        "reasons": list(verdict.reasons),
    }


def format_alert(verdict: Verdict) -> str:
    """One alert as one line of JSON. Non-ASCII characters are kept as they are."""
    return json.dumps(alert_record(verdict), ensure_ascii=False)


def alerts_jsonl_text(verdicts: Iterable[Verdict]) -> str:
    """Several alerts as JSON Lines text: what ``AlertWriter`` puts in the file."""
    return "".join(format_alert(verdict) + "\n" for verdict in verdicts)


class AlertWriter:
    """Writes alerts to a JSON Lines file, one line per alert, flushed at once."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.count = 0
        self._file = open_output(self.path)

    def write(self, verdict: Verdict) -> None:
        """Append one alert and flush it to disk."""
        self._file.write(format_alert(verdict) + "\n")
        self._file.flush()
        self.count += 1

    def close(self) -> None:
        """Close the file."""
        self._file.close()

    def __enter__(self) -> "AlertWriter":
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 traceback: TracebackType | None) -> None:
        self.close()
