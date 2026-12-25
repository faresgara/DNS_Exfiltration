"""Demo interface: analyse a PCAP file in the browser and download the results.

Start it from the project folder, then open the address printed in the terminal:

    streamlit run gui/app.py

This page only displays results. The analysis is the same function the command line uses
(dnsexfil.analysis), so both always agree. The page sends nothing on the network:
.streamlit/config.toml keeps it on this computer (127.0.0.1) and turns off Streamlit's usage
statistics, and the page refuses to start without those settings.

Text that comes from the capture (domain names, file names) is only shown in tables and plain
text, never in Markdown or HTML, so a crafted name cannot change the page.
"""

from datetime import datetime, timezone
from pathlib import Path

import pandas as pd
import streamlit as st
from pandas.io.formats.style import Styler
from streamlit.runtime.uploaded_file_manager import UploadedFile

from dnsexfil.alerts import alerts_jsonl_text
from dnsexfil.analysis import (MAX_CAPTURE_BYTES, RULES_ONLY_WARNING, AnalysisResult,
                               analyse_capture_bytes, describe_problems)
from dnsexfil.capture import CaptureError
from dnsexfil.classifier import DomainClassifier, ModelError, load_model
from dnsexfil.config import DEFAULT_CONFIG_PATH, ConfigError, config_from_bytes, load_config
from dnsexfil.records import Config, Verdict
from dnsexfil.report import MachineSummary, report_csv_text
from dnsexfil.rules import ALL_RULES, MACHINE_RULES
from dnsexfil.scoring import CRITICAL, NORMAL, SUSPECT

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULES_PATH = PROJECT_ROOT / DEFAULT_CONFIG_PATH
# Fixed path, no upload: loading an unknown .joblib file can execute code.
MODEL_PATH = PROJECT_ROOT / "models" / "classifier.joblib"
CAPTURE_TYPES = ["pcap", "pcapng", "cap"]
RULE_FILE_TYPES = ["yaml", "yml"]
DEFAULT_RULES = "Default rules"
CUSTOM_RULES = "My own rules file"
MAX_CHART_HOSTS = 8  # more lines than this make the chart unreadable
LOCAL_ADDRESSES = ("127.0.0.1", "localhost")
MACHINE_RULE_IDS = {rule.rule_id for rule in MACHINE_RULES}

RULE_NAMES = {
    "R1": "Mean subdomain length",
    "R2": "Mean entropy of subdomains",
    "R3": "Queries per minute",
    "R4": "Unique subdomains",
    "R5": "Share of TXT and NULL queries",
    "R6": "Share of NXDOMAIN responses",
    "R7": "Distinct domains answered NXDOMAIN",
}
# Background and text colour of each level. The level is also written, so colour is never the
# only way to read it.
LEVEL_STYLES = {
    NORMAL: "background-color: #DCFCE7; color: #166534; font-weight: 600",
    SUSPECT: "background-color: #FEF3C7; color: #92400E; font-weight: 600",
    CRITICAL: "background-color: #FEE2E2; color: #991B1B; font-weight: 600",
}


# --- Small helpers that turn results into tables -------------------------------------------


def clock(timestamp: float, with_date: bool = True) -> str:
    """A packet timestamp as readable UTC time."""
    moment = datetime.fromtimestamp(timestamp, timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S")


def where(parent_domain: str | None) -> str:
    """How a candidate is named: its parent domain, or "(machine level)" for a DGA verdict."""
    if parent_domain is None:
        return "(machine level)"
    return parent_domain or "(none)"


def ranking_table(rows: list[MachineSummary]) -> pd.DataFrame:
    """One line per machine, highest score first (the order of the CSV report)."""
    return pd.DataFrame([{
        "Host": row.host,
        "Score": row.max_score,
        "Level": row.level,
        "Parent domain": "-" if row.max_score == 0 else where(row.parent_domain),
        "Alerts": row.alerts,
        "Windows": row.windows,
        "First alert": "" if row.first_alert is None else clock(row.first_alert),
        "Last alert": "" if row.last_alert is None else clock(row.last_alert),
    } for row in rows], columns=["Host", "Score", "Level", "Parent domain", "Alerts",
                                 "Windows", "First alert", "Last alert"])


def alerts_table(alerts: list[Verdict]) -> pd.DataFrame:
    """One line per alert, in the order they were raised."""
    return pd.DataFrame([{
        "Time (UTC)": clock(alert.window_end),
        "Host": alert.machine,
        "Parent domain": where(alert.parent_domain),
        "Score": alert.score,
        "Level": alert.level,
        "Rules": " ".join(result.rule_id for result in alert.rules),
        "Reasons": "; ".join(alert.reasons),
    } for alert in alerts], columns=["Time (UTC)", "Host", "Parent domain", "Score", "Level",
                                     "Rules", "Reasons"])


def score_chart_table(result: AnalysisResult) -> pd.DataFrame:
    """Scores over time: one column per machine (the most suspicious ones), one row per window.

    A machine absent from a window has no value there, so its line shows a gap.
    """
    hosts = [row.host for row in result.rows[:MAX_CHART_HOSTS]]
    points = pd.DataFrame([(point.window_end, point.host, point.score)
                           for point in result.timeline if point.host in hosts],
                          columns=["window_end", "host", "score"])
    wide = points.pivot(index="window_end", columns="host", values="score")
    wide = wide.reindex(columns=[host for host in hosts if host in wide.columns])
    one_day = len({clock(end)[:10] for end in wide.index}) <= 1
    wide.index = [clock(end, with_date=not one_day) for end in wide.index]
    return wide.rename_axis("Window end").reset_index()


def rules_table(config: Config) -> pd.DataFrame:
    """The rules in force, as they were read from the rules file."""
    lines = []
    for rule_id, definition in ALL_RULES.items():
        settings = config.rules[rule_id]
        threshold = (f"{settings.threshold:.0%}" if definition.is_share
                     else f"{settings.threshold:g}")
        lines.append({
            "Rule": rule_id,
            "Measures": RULE_NAMES[rule_id],
            "Level": "Machine" if rule_id in MACHINE_RULE_IDS else "Group",
            "Triggers from": threshold,
            "Weight": settings.weight,
            "Enabled": settings.enabled,
        })
    return pd.DataFrame(lines)


def style_levels(table: pd.DataFrame) -> Styler:
    """Colour the Level column."""
    return table.style.map(lambda value: LEVEL_STYLES.get(value, ""), subset=["Level"])


# --- Page sections -------------------------------------------------------------------------


def settings_are_local() -> bool:
    """True when Streamlit listens on this computer only and sends no usage statistics."""
    return (st.get_option("server.address") in LOCAL_ADDRESSES
            and not st.get_option("browser.gatherUsageStats"))


def load_rules(mode: str, upload: UploadedFile | None) -> Config:
    """The rules chosen in the sidebar, validated exactly like the command line does."""
    if mode == DEFAULT_RULES:
        return load_config(DEFAULT_RULES_PATH)
    if upload is None:
        raise ConfigError("Upload a rules file, or choose the default rules.")
    return config_from_bytes(upload.getvalue(), upload.name)


@st.cache_resource(show_spinner=False)
def cached_model(path: Path, modified: float) -> DomainClassifier:
    """The model, loaded once. ``modified`` makes a newly trained model replace the old one."""
    return load_model(path)


def load_project_model() -> DomainClassifier:
    """The model of the project. Raises ModelError when it cannot be used."""
    modified = MODEL_PATH.stat().st_mtime if MODEL_PATH.is_file() else 0.0
    return cached_model(MODEL_PATH, modified)


def show_sidebar() -> None:
    """The upload form. Clicking "Analyse" stores the result in the session."""
    with st.sidebar:
        st.header("Analyse a capture")
        capture = st.file_uploader(
            "Capture file (PCAP or PCAPNG)", type=CAPTURE_TYPES, key="capture",
            max_upload_size=MAX_CAPTURE_BYTES // (1024 * 1024),
            help="The file is analysed on this computer. It is never sent anywhere.")
        mode = st.radio("Detection rules", [DEFAULT_RULES, CUSTOM_RULES], key="rules_mode",
                        help="Your own file must have the same keys as config/rules.yaml. "
                             "It is checked before use.")
        rules_upload = None
        if mode == CUSTOM_RULES:
            rules_upload = st.file_uploader("Rules file (YAML)", type=RULE_FILE_TYPES,
                                            key="rules_file")
        use_model = st.toggle("Use the classifier", value=True, key="use_model",
                              help="Off: threshold rules only. The model is "
                                   "models/classifier.joblib, trained by this project.")
        clicked = st.button("Analyse", type="primary", icon=":material/search:",
                            width="stretch", disabled=capture is None, key="analyse")
        st.divider()
        st.caption("Passive and offline: this page reads the file you give it and sends "
                   "nothing on the network. It is only reachable from this computer.")

    if clicked and capture is not None:
        run_analysis(capture, mode, rules_upload, use_model)


def run_analysis(capture: UploadedFile, mode: str, rules_upload: UploadedFile | None,
                 use_model: bool) -> None:
    """Analyse the uploaded capture; keep the result, or the error message, in the session."""
    st.session_state.pop("analysis", None)
    st.session_state.pop("error", None)
    try:
        config = load_rules(mode, rules_upload)
        with st.spinner("Analysing the capture..."):
            model = load_project_model() if use_model else None
            result = analyse_capture_bytes(capture.getvalue(), config, capture.name, model)
    except ModelError as error:
        st.session_state["error"] = f"{error}\nTurn off the classifier to use the rules only."
        return
    except (ConfigError, CaptureError) as error:
        st.session_state["error"] = str(error)
        return
    st.session_state["analysis"] = {
        "result": result,
        "config": config,
        "file": capture.name,
        "rules": "config/rules.yaml" if mode == DEFAULT_RULES else rules_upload.name,
        "with_model": use_model,
    }


def show_welcome() -> None:
    """What to do when no capture has been analysed yet."""
    first, second, third = st.columns(3)
    with first, st.container(border=True):
        st.markdown("**1. Upload a capture**")
        st.caption("A PCAP or PCAPNG file recorded with Wireshark or tcpdump, up to "
                   f"{MAX_CAPTURE_BYTES // (1024 * 1024)} MB.")
    with second, st.container(border=True):
        st.markdown("**2. Analyse**")
        st.caption("DNS traffic is cut into time windows. Threshold rules and a classifier "
                   "give every machine a risk score from 0 to 100.")
    with third, st.container(border=True):
        st.markdown("**3. Read and download**")
        st.caption("Ranking of the machines, alerts with their reasons, scores over time, "
                   "the CSV report and the JSON alerts.")
    st.info("No capture at hand? Upload `tests/fixtures/mixed.pcap` from the project folder: "
            "one normal machine, one DNS tunnel and one DGA.", icon=":material/lightbulb:")


def show_summary(result: AnalysisResult, config: Config) -> None:
    """Headline numbers: the traffic read, then how many machines are at each level."""
    stats = result.stats
    columns = st.columns(4)
    columns[0].metric("Packets read", f"{stats.packets:,}", border=True)
    columns[1].metric("DNS queries", f"{stats.queries:,}", border=True)
    columns[2].metric("DNS responses", f"{stats.responses:,}", border=True)
    columns[3].metric("Time windows", f"{result.windows} x {config.window_seconds:g} s",
                      border=True)

    levels = [row.level for row in result.rows]
    columns = st.columns(4)
    columns[0].metric("Critical machines", levels.count(CRITICAL), border=True,
                      icon=":material/dangerous:",
                      help=f"Highest score {config.score.critical} or more")
    columns[1].metric("Suspect machines", levels.count(SUSPECT), border=True,
                      icon=":material/warning:",
                      help=f"Highest score from {config.score.suspect} to "
                           f"{config.score.critical - 1}")
    columns[2].metric("Normal machines", levels.count(NORMAL), border=True,
                      icon=":material/check_circle:",
                      help=f"Highest score below {config.score.suspect}")
    columns[3].metric("Alerts raised", len(result.alerts), border=True,
                      icon=":material/notifications:",
                      help="One alert per window and candidate from level suspect")


def show_downloads(result: AnalysisResult) -> None:
    """The same files the command line writes with --report and --alerts."""
    left, right, _ = st.columns([1, 1, 2])
    left.download_button("Download CSV report", report_csv_text(result.rows),
                         file_name="report.csv", mime="text/csv", on_click="ignore",
                         icon=":material/download:", type="primary", width="stretch",
                         key="download_report")
    right.download_button(f"Download JSON alerts ({len(result.alerts)})",
                          alerts_jsonl_text(result.alerts), file_name="alerts.jsonl",
                          mime="application/jsonl", on_click="ignore",
                          icon=":material/download:", width="stretch", key="download_alerts")


def show_ranking(result: AnalysisResult) -> None:
    """Every machine, with its worst moment over the whole capture."""
    if not result.rows:
        st.info("No DNS traffic was found in this capture.")
        return
    st.dataframe(
        style_levels(ranking_table(result.rows)), hide_index=True, key="ranking",
        column_config={"Score": st.column_config.ProgressColumn(
            "Score", min_value=0, max_value=100, format="%d",
            help="Highest score of the machine over all windows")})


def show_alerts(result: AnalysisResult) -> None:
    """The alerts, then the details of one of them: rules, measured values and points."""
    if not result.alerts:
        st.success("No alert: no machine reached the suspect level.",
                   icon=":material/check_circle:")
        return
    st.dataframe(style_levels(alerts_table(result.alerts)), hide_index=True, key="alerts",
                 column_config={"Reasons": st.column_config.TextColumn(width="large")})

    st.subheader("Why was this alert raised?")
    index = st.selectbox(
        "Alert", range(len(result.alerts)), key="alert_choice",
        format_func=lambda i: (f"{clock(result.alerts[i].window_end)}  ·  "
                               f"{result.alerts[i].machine}  ·  "
                               f"{where(result.alerts[i].parent_domain)}  ·  "
                               f"score {result.alerts[i].score}"))
    alert = result.alerts[index]
    st.dataframe(pd.DataFrame([{
        "Rule": item.rule_id,
        "Measures": RULE_NAMES[item.rule_id],
        "Measured": round(item.measured, 2),
        "Limit": item.limit,
        "Weight": item.weight,
        "Reason": item.reason,
    } for item in alert.rules]), hide_index=True, key="alert_rules")
    for reason in alert.reasons[len(alert.rules):]:
        st.text(f"Classifier: {reason}")
    weights = sum(item.weight for item in alert.rules)
    st.text(f"Rule points: {alert.rule_points} (sum of weights {weights}, capped)   +   "
            f"model points: {alert.model_points:.1f}   =   score {alert.score} ({alert.level})")


def show_chart(result: AnalysisResult, config: Config) -> None:
    """Each machine's score window after window, with the suspect and critical limits."""
    if not result.timeline:
        st.info("No complete time window in this capture.")
        return
    table = score_chart_table(result)
    hosts = list(table.columns[1:])
    suspect, critical = config.score.suspect, config.score.critical
    series = [{"type": "line", "name": host, "encode": {"x": "Window end", "y": host},
               "showSymbol": True, "symbolSize": 7} for host in hosts]
    # The limits are drawn once, on the first line: amber band from suspect, red from critical.
    series[0]["markArea"] = {"silent": True, "data": [
        [{"yAxis": suspect, "itemStyle": {"color": "rgba(245, 158, 11, 0.10)"}},
         {"yAxis": critical}],
        [{"yAxis": critical, "itemStyle": {"color": "rgba(220, 38, 38, 0.10)"}},
         {"yAxis": 100}],
    ]}
    series[0]["markLine"] = {"silent": True, "symbol": "none", "data": [
        {"yAxis": suspect, "name": "suspect", "lineStyle": {"color": "#D97706"}},
        {"yAxis": critical, "name": "critical", "lineStyle": {"color": "#DC2626"}},
    ], "label": {"formatter": "{b} {c}"}}
    option = {
        "legend": {"top": 0},
        "tooltip": {"trigger": "axis"},
        "grid": {"left": 50, "right": 90, "top": 40, "bottom": 60},
        "dataset": {"source": table},
        "xAxis": {"type": "category", "name": "Window end (UTC)", "nameLocation": "center",
                  "nameGap": 35},
        "yAxis": {"type": "value", "min": 0, "max": 100, "name": "Score"},
        "series": series,
    }
    if len(table) > 30:
        option["dataZoom"] = [{"type": "slider"}]
    st.echarts_chart(option, height=420, key="score_chart",
                     alt="Score of each machine per time window, with the suspect and "
                         "critical limits")
    if len(result.rows) > MAX_CHART_HOSTS:
        st.caption(f"The {MAX_CHART_HOSTS} machines with the highest scores are shown.")


def show_details(result: AnalysisResult, config: Config, file: str, rules: str,
                 with_model: bool) -> None:
    """How the file was read, and the settings that were used."""
    stats = result.stats
    left, right = st.columns(2)
    with left:
        st.markdown("**Decoding**")
        st.dataframe(pd.DataFrame([
            ("File", file),
            ("Packets read", stats.packets),
            ("DNS queries", stats.queries),
            ("DNS responses", stats.responses),
            ("Skipped (malformed or incomplete DNS)", stats.skipped),
            ("Ignored (not DNS)", stats.ignored),
            ("Late events skipped", result.late_events),
        ], columns=["Item", "Value"]).astype({"Value": str}), hide_index=True, key="decoding")
    with right:
        st.markdown("**Score settings**")
        st.dataframe(pd.DataFrame([
            ("Rules file", rules),
            ("Classifier", "models/classifier.joblib" if with_model else "not used"),
            ("Time window", f"{config.window_seconds:g} s"),
            ("Minimum samples (R1, R2, R5, R6)", config.min_samples),
            ("Maximum rule points", config.score.rule_points_cap),
            ("Maximum model points", config.score.model_points_max),
            ("Suspect from", config.score.suspect),
            ("Critical from", config.score.critical),
        ], columns=["Setting", "Value"]).astype({"Value": str}), hide_index=True,
            key="settings")
    st.markdown("**Rules**")
    st.dataframe(rules_table(config), hide_index=True, key="rules")


def show_results(result: AnalysisResult, config: Config, file: str, rules: str,
                 with_model: bool) -> None:
    """Everything about one analysed capture."""
    if not with_model:
        st.warning(RULES_ONLY_WARNING.format(cap=config.score.rule_points_cap)
                   + " To reach critical, rules and classifier must agree.",
                   icon=":material/info:")
    for problem in describe_problems(result):
        st.warning(problem, icon=":material/warning:")
    st.text(f"File: {file}    Rules: {rules}")
    show_summary(result, config)
    show_downloads(result)
    ranking, alerts, chart, details = st.tabs(
        ["Ranking", f"Alerts ({len(result.alerts)})", "Score over time", "Details"])
    with ranking:
        show_ranking(result)
    with alerts:
        show_alerts(result)
    with chart:
        show_chart(result, config)
    with details:
        show_details(result, config, file, rules, with_model)


def main() -> None:
    """Draw the page."""
    st.set_page_config(page_title="DNS Exfiltration Detector", page_icon=":material/shield:",
                       layout="wide")
    st.title(":material/shield: DNS Exfiltration Detector")
    st.caption("Finds DNS tunnels, data exfiltration and DGA domains in a capture file. "
               "Every machine gets a risk score from 0 to 100.")

    if not settings_are_local():
        st.error("Start this page from the project folder, so that .streamlit/config.toml "
                 "keeps it on this computer and turns off usage statistics:",
                 icon=":material/block:")
        st.code("streamlit run gui/app.py", language="bash")
        st.stop()

    show_sidebar()
    if "error" in st.session_state:
        st.error("The analysis could not run:", icon=":material/error:")
        st.text(st.session_state["error"])  # plain text: the message may contain a file name
    analysis = st.session_state.get("analysis")
    if analysis is None:
        show_welcome()
    else:
        show_results(**analysis)


main()
