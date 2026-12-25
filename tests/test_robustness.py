"""Tests for invalid inputs (T7): one clear message, never a traceback, never silence."""

import random
import subprocess
import sys
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Packet, Raw
from scapy.utils import PcapNgWriter, wrpcap

from dnsexfil import cli
from dnsexfil.analysis import AnalysisResult, analyse_packets, describe_problems
from dnsexfil.capture import CaptureError, read_pcap
from dnsexfil.cli import main
from dnsexfil.config import DEFAULT_CONFIG_PATH, load_config
from dnsexfil.decoder import decode_message
from dnsexfil.records import DecodeStats
from lab.benchmark import MODEL, mixed_traffic, prediction_ms, tunnel_traffic, write_capture
from lab.benchmark import main as benchmark_main
from lab.generate_pcaps import CaptureSummary

Generated = tuple[Path, dict[str, CaptureSummary]]
CONFIG = load_config(DEFAULT_CONFIG_PATH)


def analyse(path: Path) -> AnalysisResult:
    return analyse_packets(read_pcap(path), CONFIG)


def frame(layer: Packet, time: float = 100.0) -> Packet:
    packet = (Ether(src="02:00:00:00:00:0a", dst="02:00:00:00:00:01")
              / IP(src="10.0.0.1", dst="10.0.0.2") / layer)
    packet.time = time
    return packet


@pytest.fixture
def mixed(generated: Generated, tmp_path: Path) -> Path:
    """A private copy of mixed.pcap, that a test may damage."""
    path = tmp_path / "copy.pcap"
    path.write_bytes((generated[0] / "mixed.pcap").read_bytes())
    return path


# --- Refused inputs: one line, exit code 1 ------------------------------------------------


@pytest.mark.parametrize("content, message", [
    (None, "File not found"),
    (b"", "Not a valid PCAP"),
    (b"just some text, not a capture", "Not a valid PCAP"),
    (b"\xd4\xc3\xb2\xa1", "Not a valid PCAP"),  # the right first bytes, then nothing
    (b"\x0a\x0d\x0d\x0a", "Not a valid PCAP"),
    ("folder", "Not a file"),
])
def test_refused_capture(tmp_path: Path, capsys: pytest.CaptureFixture[str],
                         content: bytes | str | None, message: str) -> None:
    path = tmp_path / "input.pcap"
    if content == "folder":
        path.mkdir()
    elif content is not None:
        path.write_bytes(content)
    assert main(["pcap", str(path)]) == 1
    error = capsys.readouterr().err
    assert error.startswith("error: ") and message in error
    assert len(error.splitlines()) == 1


@pytest.mark.parametrize("option, message", [
    ("--config", "invalid YAML"),
    ("--model", "Not a valid model file"),
])
def test_refused_settings(mixed: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str],
                          option: str, message: str) -> None:
    bad = tmp_path / "bad"
    bad.write_text("rules: [not closed", encoding="utf-8")
    assert main(["pcap", str(mixed), option, str(bad)]) == 1
    error = capsys.readouterr().err
    assert message in error
    assert len(error.splitlines()) == 1


def test_unknown_interface(monkeypatch: pytest.MonkeyPatch,
                           capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("dnsexfil.capture._check_npcap", lambda: None)
    assert main(["live", "--interface", "no-such-card", "--duration", "1"]) == 1
    error = capsys.readouterr().err
    assert "Unknown interface: 'no-such-card'" in error
    assert "Traceback" not in error


@pytest.mark.parametrize("option", ["--alerts", "--report", "--config", "--model"])
def test_empty_path_is_refused(mixed: Path, capsys: pytest.CaptureFixture[str],
                               option: str) -> None:
    with pytest.raises(SystemExit) as stopped:
        main(["pcap", str(mixed), option, ""])
    assert stopped.value.code == 2
    assert f"argument {option}: the path is empty" in capsys.readouterr().err


def test_outputs_never_replace_an_input(mixed: Path, tmp_path: Path,
                                        capsys: pytest.CaptureFixture[str]) -> None:
    before = mixed.read_bytes()
    same = tmp_path / "same.txt"
    for arguments, message in [
        (["--report", str(mixed)], "--report would overwrite the capture"),
        (["--alerts", str(tmp_path / "x" / ".." / mixed.name)], "would overwrite the capture"),
        (["--alerts", str(DEFAULT_CONFIG_PATH)], "would overwrite the rules file"),
        (["--alerts", str(same), "--report", str(same)], "would overwrite the alerts"),
    ]:
        assert main(["pcap", str(mixed), *arguments]) == 1
        assert message in capsys.readouterr().err
    assert mixed.read_bytes() == before


# --- Damaged captures: analysed up to the damage ------------------------------------------


def test_intact_files_have_no_problem(generated: Generated, tmp_path: Path) -> None:
    folder, _ = generated
    for name in ("normal.pcap", "tunnel.pcap", "dga.pcap", "mixed.pcap", "malformed.pcap"):
        assert describe_problems(analyse(folder / name)) == [], name
    path = tmp_path / "mixed.pcapng"
    with PcapNgWriter(str(path)) as writer:
        writer.write(list(read_pcap(folder / "mixed.pcap")))
    assert describe_problems(analyse(path)) == []


def test_truncated_file_warns_and_keeps_the_beginning(
        generated: Generated, capsys: pytest.CaptureFixture[str],
        caplog: pytest.LogCaptureFixture) -> None:
    folder, summaries = generated
    complete = summaries["corrupted.pcap"].packets
    assert main(["pcap", str(folder / "corrupted.pcap")]) == 0
    assert f"damaged or cut after packet {complete}:" in caplog.text
    assert "Pcap: packet has been truncated" not in caplog.text  # Scapy's obscure message
    assert "Ranking" in capsys.readouterr().out


@pytest.mark.parametrize("suffix", ["pcap", "pcapng"])
def test_every_cut_is_detected(generated: Generated, tmp_path: Path, suffix: str) -> None:
    packets = list(read_pcap(generated[0] / "normal.pcap"))[:6]
    path = tmp_path / f"small.{suffix}"
    if suffix == "pcap":
        wrpcap(str(path), packets)
    else:
        with PcapNgWriter(str(path)) as writer:
            writer.write(packets)
    content = path.read_bytes()
    intact, previous = [], -1
    for size in range(200, len(content) + 1):
        path.write_bytes(content[:size])
        damaged_after = read_pcap(path).damaged_after
        if damaged_after is None:
            intact.append(size)  # the cut is exactly between two packets
        else:
            assert damaged_after >= previous
            previous = damaged_after
    assert len(content) in intact
    assert len(intact) <= len(packets)


def test_damage_in_the_middle_is_detected(mixed: Path) -> None:
    content = bytearray(mixed.read_bytes())
    content[5000:8000] = random.Random(1).randbytes(3000)
    mixed.write_bytes(content)
    [problem] = describe_problems(analyse(mixed))
    assert problem.startswith("The file is damaged or cut after packet ")


def test_random_damage_never_crashes(mixed: Path) -> None:
    rng = random.Random(7)
    original = mixed.read_bytes()[:40_000]
    analysed = 0
    for _ in range(60):
        content = bytearray(original[:rng.randrange(1, len(original))])
        for _ in range(rng.randint(1, 200)):
            content[rng.randrange(len(content))] = rng.randrange(256)
        mixed.write_bytes(content)
        try:
            describe_problems(analyse(mixed))
            analysed += 1
        except CaptureError:
            pass  # refused with a clear message: also a good answer
    assert analysed > 10


def test_random_messages_never_crash_the_decoder() -> None:
    rng = random.Random(8)
    valid = (b"\x12\x34\x01\x00\x00\x01" + bytes(6)
             + b"\x03www\x07example\x03com\x00\x00\x10\x00\x01")
    decoded = 0
    for _ in range(5000):
        wire = bytearray(valid[:rng.randint(0, len(valid))] + rng.randbytes(rng.randint(0, 8)))
        if wire:
            wire[rng.randrange(len(wire))] = rng.randrange(256)
        decoded += decode_message(bytes(wire), 0.0, "a", "b", "udp") is not None
    assert 0 < decoded < 5000


# --- Captures that would give a silent, misleading result ---------------------------------


def test_capture_without_dns_says_so(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    path = tmp_path / "web.pcap"
    wrpcap(str(path), [frame(TCP(sport=50000, dport=443))] * 5)
    assert main(["pcap", str(path)]) == 0
    assert "No DNS traffic found: none of the 5 packets uses port 53" in caplog.text


def test_capture_without_packets_says_so(mixed: Path) -> None:
    mixed.write_bytes(mixed.read_bytes()[:24])  # the header of the file only
    assert describe_problems(analyse(mixed)) == ["No packet to analyse."]


def test_only_malformed_dns_says_so(tmp_path: Path) -> None:
    path = tmp_path / "malformed.pcap"
    wrpcap(str(path), [frame(UDP(sport=50000, dport=53) / Raw(b"\x01\x02\x03"))] * 3)
    [problem] = describe_problems(analyse(path))
    assert problem == "No readable DNS message: all 3 are malformed or incomplete."


def test_packets_not_in_time_order_give_a_warning(
        generated: Generated, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    packets = list(read_pcap(generated[0] / "mixed.pcap"))
    path = tmp_path / "reversed.pcap"
    wrpcap(str(path), packets[::-1])
    result = analyse(path)
    share = f"{result.late_events / (result.stats.queries + result.stats.responses):.0%}"
    assert result.late_events > len(packets) / 2  # only the last minute was analysed
    assert main(["pcap", str(path)]) == 0
    assert f"{share} of the DNS messages were skipped" in caplog.text
    assert "reordercap" in caplog.text


@pytest.mark.parametrize("late, expected", [(0, 0), (9, 0), (10, 1)])
def test_late_events_warning_starts_at_one_percent(late: int, expected: int) -> None:
    result = AnalysisResult(stats=DecodeStats(packets=1000, queries=500, responses=500),
                            rows=[], late_events=late)
    assert len(describe_problems(result)) == expected


# --- Interruption, disk and terminal ------------------------------------------------------


@pytest.mark.parametrize("error, code, message", [
    (KeyboardInterrupt(), 130, "Interrupted"),
    (OSError(28, "No space left on device"), 1, "error: No space left on device"),
])
def test_interruption_and_full_disk(mixed: Path, monkeypatch: pytest.MonkeyPatch,
                                    capsys: pytest.CaptureFixture[str],
                                    error: BaseException, code: int, message: str) -> None:
    def fail(*args: object, **options: object) -> None:
        raise error

    monkeypatch.setattr(cli, "analyse_packets", fail)
    assert main(["pcap", str(mixed)]) == code
    assert message in capsys.readouterr().err


def test_file_name_the_terminal_cannot_display(generated: Generated, tmp_path: Path) -> None:
    path = tmp_path / "capture-\u6f22-\u0639.pcap"
    path.write_bytes((generated[0] / "normal.pcap").read_bytes())
    result = subprocess.run([sys.executable, "-c",
                             "import sys; sys.stdout.reconfigure(encoding='ascii');"
                             "from dnsexfil.cli import main; sys.exit(main())",
                             "pcap", str(path)], capture_output=True, check=False)
    assert result.returncode == 0, result.stderr
    assert b"capture-\\u6f22-\\u0639.pcap" in result.stdout


# --- Benchmark ----------------------------------------------------------------------------


@pytest.mark.parametrize("traffic", [mixed_traffic, tunnel_traffic])
def test_benchmark_captures_are_valid(tmp_path: Path, traffic: object) -> None:
    path = tmp_path / "benchmark.pcap"
    write_capture(path, traffic(random.Random(1), 500))
    result = analyse(path)
    assert describe_problems(result) == []
    assert (result.stats.queries, result.stats.responses) == (500, 500)
    assert result.stats.skipped == result.stats.ignored == 0
    if MODEL.is_file():
        assert prediction_ms(path) > 0


def test_benchmark_runs(monkeypatch: pytest.MonkeyPatch,
                        capsys: pytest.CaptureFixture[str]) -> None:
    # A small size checks the script, not the speed: loading the program takes most of the time.
    monkeypatch.setattr("lab.benchmark.TARGET_SECONDS", 1e9)
    monkeypatch.setattr("sys.argv", ["benchmark.py", "--queries", "200"])
    assert benchmark_main() == 0
    output = capsys.readouterr().out
    assert "mixed    200 queries" in output and "tunnel   200 queries" in output
