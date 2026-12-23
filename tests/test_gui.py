"""Tests for the demo interface, gui/app.py.

Streamlit's AppTest runs the page inside the test process: no server, no browser, no port.
"""

import tomllib
from pathlib import Path

import pandas as pd
import pytest
import streamlit
from streamlit.testing.v1 import AppTest

from lab.generate_pcaps import CaptureSummary, DGA_HOST, NORMAL_HOST, TUNNEL_HOST

APP = Path(__file__).resolve().parents[1] / "gui" / "app.py"
STREAMLIT_CONFIG = Path(__file__).resolve().parents[1] / ".streamlit" / "config.toml"
TIMEOUT = 30  # seconds; the first run imports Scapy and pandas

Generated = tuple[Path, dict[str, CaptureSummary]]


def start() -> AppTest:
    app = AppTest.from_file(str(APP), default_timeout=TIMEOUT)
    app.run()
    assert not app.exception
    return app


def analyse(app: AppTest, name: str, content: bytes) -> AppTest:
    app.file_uploader(key="capture").upload(name, content)
    app.run()
    app.button(key="analyse").click()
    app.run()
    assert not app.exception
    return app


def table(app: AppTest, *columns: str) -> pd.DataFrame:
    """The table whose first columns are ``columns`` (AppTest does not expose table keys)."""
    for element in app.dataframe:
        if tuple(element.value.columns[:len(columns)]) == columns:
            return element.value
    raise AssertionError(f"no table starting with {columns}")


def rules_with(old: str, new: str) -> bytes:
    text = Path("config/rules.yaml").read_text(encoding="utf-8")
    assert old in text
    return text.replace(old, new, 1).encode("utf-8")


# --- Settings ------------------------------------------------------------------------------


def test_streamlit_settings_keep_the_page_local() -> None:
    settings = tomllib.loads(STREAMLIT_CONFIG.read_text(encoding="utf-8"))
    assert settings["server"]["address"] == "127.0.0.1"
    assert settings["server"]["headless"] is True  # no e-mail prompt on the first run
    assert settings["server"]["maxUploadSize"] == 200
    assert settings["browser"]["gatherUsageStats"] is False
    assert "font" not in settings["theme"]  # a web font would be downloaded


def test_page_refuses_to_start_with_usage_statistics(monkeypatch: pytest.MonkeyPatch) -> None:
    real_get_option = streamlit.get_option

    def get_option(name: str) -> object:
        return True if name == "browser.gatherUsageStats" else real_get_option(name)

    monkeypatch.setattr(streamlit, "get_option", get_option)
    app = start()
    assert app.error
    assert not app.file_uploader  # nothing else is drawn


# --- Before any analysis -------------------------------------------------------------------


def test_page_starts_with_instructions() -> None:
    app = start()
    assert app.title[0].value.endswith("DNS Exfiltration Detector")
    assert "tests/fixtures/mixed.pcap" in app.info[0].value
    assert app.button(key="analyse").disabled  # nothing to analyse yet
    assert not app.error


# --- Analysing a capture --------------------------------------------------------------------


def test_mixed_capture_is_analysed(generated: Generated) -> None:
    folder, _ = generated
    app = analyse(start(), "mixed.pcap", (folder / "mixed.pcap").read_bytes())
    assert not app.error
    ranking = table(app, "Host", "Score")
    assert list(ranking["Host"]) == [TUNNEL_HOST, DGA_HOST, NORMAL_HOST]
    assert list(ranking["Score"]) == [60, 30, 0]
    assert list(ranking["Level"]) == ["suspect", "normal", "normal"]
    assert ranking["Parent domain"][0] == "tunnel.test"

    alerts = table(app, "Time (UTC)")
    assert len(alerts) == 3
    assert set(alerts["Host"]) == {TUNNEL_HOST}
    assert "unique subdomains" in alerts["Reasons"][0]

    metrics = {metric.label: metric.value for metric in app.metric}
    assert metrics["Suspect machines"] == "1"
    assert metrics["Alerts raised"] == "3"
    assert "rules-only mode" in app.warning[0].value


def test_alert_explanation_shows_the_rules(generated: Generated) -> None:
    folder, _ = generated
    app = analyse(start(), "mixed.pcap", (folder / "mixed.pcap").read_bytes())
    rules = table(app, "Rule", "Measures", "Measured")
    assert list(rules["Rule"]) == ["R1", "R2", "R3", "R4", "R5"]
    assert any("score 60 (suspect)" in text.value for text in app.text)


def test_file_that_is_not_a_capture(tmp_path: Path) -> None:
    app = analyse(start(), "notes.pcap", b"this is not a capture")
    assert app.error
    assert any(text.value == "Not a valid PCAP or PCAPNG file: notes.pcap" for text in app.text)
    assert "analysis" not in app.session_state


# --- Custom rules ---------------------------------------------------------------------------


def choose_own_rules(app: AppTest, content: bytes | None) -> AppTest:
    app.radio(key="rules_mode").set_value("My own rules file")
    app.run()
    if content is not None:
        app.file_uploader(key="rules_file").upload("my_rules.yaml", content)
        app.run()
    return app


def test_own_rules_change_the_result(generated: Generated) -> None:
    folder, _ = generated
    # Same change as the Phase 4 check: R4 can no longer trigger.
    content = rules_with("threshold: 50\n", "threshold: 100000\n")
    app = choose_own_rules(start(), content)
    app = analyse(app, "mixed.pcap", (folder / "mixed.pcap").read_bytes())
    alerts = table(app, "Time (UTC)")
    assert set(alerts["Rules"]) == {"R1 R2 R3 R5"}
    assert "my_rules.yaml" in app.text[0].value


def test_invalid_own_rules_give_a_clear_error(generated: Generated) -> None:
    folder, _ = generated
    content = rules_with("threshold: 50\n", "threshold: abc\n")
    app = choose_own_rules(start(), content)
    app = analyse(app, "mixed.pcap", (folder / "mixed.pcap").read_bytes())
    assert app.error
    assert any(text.value == "my_rules.yaml: rules.R4.threshold must be a number, got 'abc'"
               for text in app.text)


def test_own_rules_chosen_but_not_uploaded(generated: Generated) -> None:
    folder, _ = generated
    app = choose_own_rules(start(), None)
    app = analyse(app, "mixed.pcap", (folder / "mixed.pcap").read_bytes())
    assert any("Upload a rules file" in text.value for text in app.text)
