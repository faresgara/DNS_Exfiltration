"""Tests for reading PCAP files and for the synthetic capture generator."""

from pathlib import Path

import pytest

from dnsexfil.capture import CaptureError, read_pcap
from lab.generate_pcaps import CaptureSummary, generate_all

FILES = ["normal.pcap", "tunnel.pcap", "dga.pcap", "mixed.pcap", "malformed.pcap"]

Generated = tuple[Path, dict[str, CaptureSummary]]


@pytest.mark.parametrize("file_name", FILES)
def test_every_packet_is_read(generated: Generated, file_name: str) -> None:
    folder, summaries = generated
    assert sum(1 for _ in read_pcap(folder / file_name)) == summaries[file_name].packets


def test_truncated_file_gives_the_packets_before_the_cut(generated: Generated) -> None:
    folder, summaries = generated
    packets = list(read_pcap(folder / "corrupted.pcap"))
    complete = summaries["corrupted.pcap"].packets
    # Scapy returns the complete packets, then what is left of the cut one.
    assert len(packets) == complete + 1
    assert len(bytes(packets[-1])) < len(bytes(packets[-2]))


def test_generator_is_reproducible(tmp_path: Path, generated: Generated) -> None:
    folder, _ = generated
    generate_all(tmp_path)
    for file_name in FILES + ["corrupted.pcap"]:
        assert (tmp_path / file_name).read_bytes() == (folder / file_name).read_bytes()


def test_missing_file_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="File not found"):
        read_pcap(tmp_path / "missing.pcap")


def test_directory_is_a_clear_error(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="Not a file"):
        read_pcap(tmp_path)


def test_text_file_is_a_clear_error(tmp_path: Path) -> None:
    text_file = tmp_path / "notes.pcap"
    text_file.write_text("This is not a capture.\n", encoding="utf-8")
    with pytest.raises(CaptureError, match="Not a valid PCAP"):
        read_pcap(text_file)


def test_refused_file_is_closed(tmp_path: Path) -> None:
    # On Windows an open file cannot be deleted: this fails if the file was left open.
    text_file = tmp_path / "notes.pcap"
    text_file.write_bytes(b"This is not a capture.\n")
    with pytest.raises(CaptureError) as caught:
        read_pcap(text_file)
    text_file.unlink()  # while the exception, and what it references, is still alive
    assert caught.value is not None
    assert not text_file.exists()
