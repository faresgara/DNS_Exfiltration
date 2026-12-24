"""Tests for live capture. No administrator rights: a fake socket replaces the network card.

The real capture thread, queue, pipeline and command run; only the packets are fake.
"""

import ast
import signal
import sys
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace

import pytest
from scapy.config import conf
from scapy.packet import Packet
from scapy.supersocket import SuperSocket

from dnsexfil import capture, cli
from dnsexfil.analysis import analyse_packets
from dnsexfil.capture import CaptureError, LiveCapture, find_interface, open_interface, read_pcap
from dnsexfil.cli import main
from dnsexfil.config import parse_config
from dnsexfil.features import CLOCK_GRACE_SECONDS, WindowAggregator, window_start
from dnsexfil.records import Config, Verdict, WindowResult
from lab.generate_pcaps import CaptureSummary
from tests.test_config import VALID
from tests.test_windows import query

Generated = tuple[Path, dict[str, CaptureSummary]]
STARTING: Config = parse_config(VALID, "starting values")
SOURCE_FOLDER = Path(capture.__file__).parent


class FakeSocket(SuperSocket):
    """Delivers prepared packets, then stays silent like a quiet network."""

    nonblocking_socket = True

    def __init__(self, packets: list[Packet], when_silent: Callable[[], None] | None = None,
                 breaks: bool = False) -> None:
        self.waiting = list(packets)
        self.when_silent = when_silent
        self.breaks = breaks  # True: the interface disappears after the last packet

    def recv(self, x: int = 0, **kwargs: object) -> Packet | None:
        if self.waiting:
            return self.waiting.pop(0)
        if self.breaks:
            raise OSError("interface disconnected")
        return None

    @staticmethod
    def select(sockets: list["FakeSocket"], remain: float | None = None) -> list["FakeSocket"]:
        [fake] = sockets
        if fake.waiting or fake.breaks:
            return [fake]
        if fake.when_silent is not None:
            action, fake.when_silent = fake.when_silent, None
            action()
        time.sleep(0.01)
        return []

    def close(self) -> None:
        self.closed = True


class PacketClock:
    """A fake clock showing the time of the last packet analysed."""

    def __init__(self) -> None:
        self.now = 0.0

    def follow(self, packets: Iterator[Packet | None]) -> Iterator[Packet | None]:
        for packet in packets:
            if packet is not None:
                self.now = float(packet.time)
            yield packet


def mixed_packets(generated: Generated) -> list[Packet]:
    return list(read_pcap(generated[0] / "mixed.pcap"))


def recent(packets: list[Packet]) -> list[Packet]:
    """Move packets to the next minute, so that the real clock never closes their windows."""
    first = window_start(float(packets[0].time), 60.0)
    shift = window_start(time.time(), 60.0) + 60.0 - first
    for packet in packets:
        packet.time = float(packet.time) + shift
    return packets


@pytest.fixture
def fake_card(monkeypatch: pytest.MonkeyPatch) -> Callable[[SuperSocket], None]:
    """Make the live command use a fake network card named "fake0"."""
    def install(socket: SuperSocket) -> None:
        monkeypatch.setattr(cli, "find_interface", lambda name: SimpleNamespace(name=name))
        monkeypatch.setattr(cli, "open_interface", lambda interface: socket)
    return install


# --- Same analysis as PCAP mode -----------------------------------------------------------


def test_live_and_pcap_give_the_same_results(generated: Generated) -> None:
    from_file = analyse_packets(read_pcap(generated[0] / "mixed.pcap"), STARTING)

    stop, clock = threading.Event(), PacketClock()
    socket = FakeSocket(mixed_packets(generated), when_silent=stop.set)
    live = LiveCapture(socket, stop)
    from_live = analyse_packets(clock.follow(live.packets()), STARTING, clock=lambda: clock.now)

    assert len(from_file.alerts) == 3
    assert from_live.alerts == from_file.alerts
    assert from_live.rows == from_file.rows
    assert from_live.stats == from_file.stats
    assert from_live.late_events == 0
    assert (live.dropped, live.failed, socket.closed) == (0, False, True)


# --- Windows closed by the clock ----------------------------------------------------------


def test_alert_comes_out_within_10_s_when_traffic_stops(generated: Generated) -> None:
    [*packets] = read_pcap(generated[0] / "tunnel.pcap")
    end = window_start(float(packets[0].time), 60.0) + 60.0
    clock = SimpleNamespace(now=0.0)
    closed_at: list[float] = []

    def silent_after_one_window() -> Iterator[Packet | None]:
        for packet in packets:
            if packet.time < end:
                clock.now = float(packet.time)
                yield packet
        while clock.now < end + 30:
            clock.now += capture.POLL_SECONDS
            yield None
        assert closed_at, "the window must close before the capture ends"

    def on_window(window: WindowResult, verdicts: list[Verdict]) -> None:
        assert max(verdict.score for verdict in verdicts) == 60
        closed_at.append(clock.now)

    result = analyse_packets(silent_after_one_window(), STARTING, on_window=on_window,
                             clock=lambda: clock.now)
    assert len(result.alerts) == 1
    [moment] = closed_at
    assert CLOCK_GRACE_SECONDS <= moment - end < 10


def test_window_closes_with_the_real_clock_and_no_new_packet(generated: Generated) -> None:
    config = parse_config({**VALID, "window_seconds": 1}, "1 s windows")
    packet = mixed_packets(generated)[0]
    packet.time = time.time()
    end = window_start(packet.time, 1.0) + 1.0
    stop = threading.Event()
    delays: list[float] = []

    def on_window(window: WindowResult, verdicts: list[Verdict]) -> None:
        delays.append(time.time() - end)
        assert not stop.is_set()  # closed by the clock, not by the end of the capture
        stop.set()

    live = LiveCapture(FakeSocket([packet]), stop, duration=20)
    analyse_packets(live.packets(), config, on_window=on_window)
    [delay] = delays
    assert 0 < delay < 10


def test_window_stays_open_during_the_grace_period() -> None:
    aggregator = WindowAggregator(60.0)
    aggregator.add(query(10.0, "a.example.com"))
    assert aggregator.close_ended(60.0 + CLOCK_GRACE_SECONDS - 0.1) == []
    aggregator.add(query(59.9, "b.example.com"))  # captured in time, analysed a bit late
    [window] = aggregator.close_ended(60.0 + CLOCK_GRACE_SECONDS)
    assert window.groups[0].queries == 2
    assert aggregator.close_ended(1000.0) == []  # nothing is open any more


def test_window_closed_by_the_clock_is_never_opened_again() -> None:
    aggregator = WindowAggregator(60.0)
    aggregator.add(query(10.0, "a.example.com"))
    assert len(aggregator.close_ended(70.0)) == 1
    aggregator.add(query(59.9, "late.example.com"))
    assert aggregator.late_events == 1
    assert aggregator.flush() == []
    aggregator.add(query(60.0, "next.example.com"))  # the next window works normally
    assert aggregator.flush()[0].start == 60.0


def test_clock_is_not_checked_while_packets_are_waiting(generated: Generated) -> None:
    stop, all_queued = threading.Event(), threading.Event()
    socket = FakeSocket(mixed_packets(generated)[:50], when_silent=all_queued.set)
    source = LiveCapture(socket, stop).packets()
    received = [next(source)]
    assert all_queued.wait(5)
    # The analysis is now 49 packets behind, and the capture is still running.
    received += [next(source) for _ in range(49)]
    assert None not in received
    assert next(source) is None  # nothing is waiting any more: the clock can be checked
    stop.set()
    assert list(source) == []


# --- Stopping -----------------------------------------------------------------------------


def test_ctrl_c_stops_cleanly_and_writes_the_files(
        generated: Generated, tmp_path: Path, capsys: pytest.CaptureFixture[str],
        fake_card: Callable[[SuperSocket], None]) -> None:
    packets = recent(mixed_packets(generated))
    fake_card(FakeSocket(packets, when_silent=lambda: signal.raise_signal(signal.SIGINT)))
    handler = signal.getsignal(signal.SIGINT)
    alerts, report = tmp_path / "alerts.jsonl", tmp_path / "report.csv"

    assert main(["live", "--interface", "fake0", "--alerts", str(alerts),
                 "--report", str(report)]) == 0

    output = capsys.readouterr().out
    assert "Interface:      fake0" in output
    assert f"Packets read:   {len(packets)}" in output  # nothing received is lost
    assert output.count("ALERT ") == 6  # tunnel and DGA, 3 windows each
    assert len(alerts.read_text(encoding="utf-8").splitlines()) == 6
    assert report.read_text(encoding="utf-8").startswith("host,max_score,level")
    assert signal.getsignal(signal.SIGINT) is handler  # Ctrl+C behaves normally again


def test_live_command_uses_the_model(
        generated: Generated, capsys: pytest.CaptureFixture[str],
        fake_card: Callable[[SuperSocket], None]) -> None:
    packets = recent(mixed_packets(generated))
    fake_card(FakeSocket(packets, when_silent=lambda: signal.raise_signal(signal.SIGINT)))
    assert main(["live", "--interface", "fake0", "--model", "models/classifier.joblib"]) == 0
    output = capsys.readouterr().out
    assert output.count(", critical") == output.count("ALERT ") == 6


def test_duration_stops_the_capture(fake_card: Callable[[SuperSocket], None],
                                    capsys: pytest.CaptureFixture[str]) -> None:
    fake_card(FakeSocket([]))
    start = time.monotonic()
    assert main(["live", "--interface", "fake0", "--duration", "1"]) == 0
    assert 1 <= time.monotonic() - start < 5
    assert "Packets read:   0" in capsys.readouterr().out


def test_interface_lost_during_the_capture_keeps_the_results(
        generated: Generated, tmp_path: Path, capsys: pytest.CaptureFixture[str],
        fake_card: Callable[[SuperSocket], None]) -> None:
    packets = recent(mixed_packets(generated))
    fake_card(FakeSocket(packets, breaks=True))
    report = tmp_path / "report.csv"
    assert main(["live", "--interface", "fake0", "--report", str(report)]) == 1
    captured = capsys.readouterr()
    assert "stopped unexpectedly" in captured.err
    assert f"Packets read:   {len(packets)}" in captured.out
    assert report.exists()


def test_full_queue_counts_the_lost_packets(generated: Generated,
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(capture, "QUEUE_SIZE", 10)
    stop = threading.Event()
    live = LiveCapture(FakeSocket(mixed_packets(generated)[:50], when_silent=stop.set), stop)
    source = live.packets()
    kept = [next(source)]
    stop.wait(5)
    kept += [packet for packet in source if packet is not None]
    assert live.dropped > 0
    assert len(kept) + live.dropped == 50


# --- Clear errors -------------------------------------------------------------------------


def test_unknown_interface_is_one_clear_message(capsys: pytest.CaptureFixture[str],
                                                monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(capture, "_check_npcap", lambda: None)
    assert main(["live", "--interface", "does-not-exist"]) != 0
    error = capsys.readouterr().err
    assert "Unknown interface: 'does-not-exist'" in error
    assert len(error.strip().splitlines()) == 1


def test_missing_npcap_is_one_clear_message(capsys: pytest.CaptureFixture[str],
                                            monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(conf, "use_pcap", False)
    with pytest.raises(CaptureError, match="Npcap is not installed"):
        find_interface("Wi-Fi")


@pytest.mark.parametrize(("problem", "message"), [
    (PermissionError("denied"), "No permission to capture on fake0"),
    (OSError("Access is denied"), "Cannot capture on fake0: Access is denied"),
])
def test_missing_rights_give_a_clear_message(problem: Exception, message: str) -> None:
    def refuse(**kwargs: object) -> SuperSocket:
        raise problem

    interface = SimpleNamespace(name="fake0", l2listen=lambda: refuse)
    with pytest.raises(CaptureError, match=message):
        open_interface(interface)


def test_list_interfaces_prints_names_and_addresses(capsys: pytest.CaptureFixture[str],
                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    card = SimpleNamespace(name="fake0", ip="10.0.0.1", description="Test card")
    monkeypatch.setattr(cli, "list_interfaces", lambda: [card])
    assert main(["live", "--list-interfaces"]) == 0
    assert "fake0  10.0.0.1         Test card" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [
    ["live"],
    ["live", "--interface", "fake0", "--duration", "0"],
    ["live", "--interface", "fake0", "--duration", "-5"],
    ["live", "--interface", "fake0", "--duration", "abc"],
    ["live", "--interface", "fake0", "--list-interfaces"],
])
def test_invalid_live_arguments_are_refused(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(argv)
    assert exit_info.value.code != 0


def test_domain_from_the_network_cannot_control_the_terminal() -> None:
    assert cli._where("a\x1b[2J\x9d.test") == "a\\x1b[2J\\x9d.test"


# --- Passive tool -------------------------------------------------------------------------

SENDING_NAMES = {"send", "sendp", "sendpfast", "sr", "sr1", "sr1flood", "srflood", "srloop",
                 "srp", "srp1", "srp1flood", "srpflood", "srploop", "sndrcv", "sendto",
                 "sendall", "tcp_connect", "traceroute", "arping"}
NETWORK_MODULES = {"socket", "requests", "urllib", "http", "dns.resolver", "dns.query",
                   "dns.asyncresolver", "dns.asyncquery", "scapy.all"}


def forbidden_uses(code: str) -> set[str]:
    """Names used or imported in the code that could send something on the network."""
    found = set()
    for node in ast.walk(ast.parse(code)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names = [module] + [f"{module}.{alias.name}" for alias in node.names]
            found |= {alias.name for alias in node.names} & SENDING_NAMES
        elif isinstance(node, ast.Attribute):
            found |= {node.attr} & SENDING_NAMES
            continue
        elif isinstance(node, ast.Name):
            found |= {node.id} & SENDING_NAMES
            continue
        else:
            continue
        found |= {name for name in names for module in NETWORK_MODULES
                  if name == module or name.startswith(module + ".")}
    return found


@pytest.mark.parametrize("code", [
    "from scapy.sendrecv import sendp", "from scapy.all import *", "import dns.resolver",
    "from dns import resolver", "socket_object.send(b'x')", "sr1(packet)",
])
def test_the_passive_check_detects_sending_code(code: str) -> None:
    assert forbidden_uses(code)


@pytest.mark.parametrize("path", sorted(SOURCE_FOLDER.glob("**/*.py")), ids=lambda p: p.name)
def test_source_code_never_sends(path: Path) -> None:
    assert forbidden_uses(path.read_text(encoding="utf-8")) == set()
