"""Shared test fixtures."""

from pathlib import Path

import pytest

from lab.generate_pcaps import CaptureSummary, generate_all


@pytest.fixture(scope="session")
def generated(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict[str, CaptureSummary]]:
    """Synthetic captures written once per test run, with the description of their content.

    Generated fresh, so the tests never depend on stale files in tests/fixtures.
    """
    folder = tmp_path_factory.mktemp("pcaps")
    return folder, generate_all(folder)
