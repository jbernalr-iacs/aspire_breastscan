import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "api_aspire"))

FAKE_JOBMAN = os.path.join(ROOT, "tools", "fake-jobman", "jobman")


@pytest.fixture
def fake_jobman(tmp_path, monkeypatch):
    """Point the adapter to the simulated CLI with an isolated state folder."""
    monkeypatch.setenv("JOBMAN_BIN", FAKE_JOBMAN)
    monkeypatch.setenv("FAKE_JOBMAN_HOME", str(tmp_path / "fake-jobman-state"))
    monkeypatch.setenv("JOBMAN_SERVICE_API_TOKEN", "dummy-token-for-tests")
    for knob in ("FAKE_JOBMAN_PENDING_SECONDS", "FAKE_JOBMAN_DELAY", "FAKE_JOBMAN_MALFORMED"):
        monkeypatch.delenv(knob, raising=False)
    yield FAKE_JOBMAN
    # Kill anything still running from this test.
    os.system(
        f'JOBMAN_SERVICE_API_TOKEN=x FAKE_JOBMAN_HOME="{tmp_path / "fake-jobman-state"}" '
        f'"{FAKE_JOBMAN}" delete --all >/dev/null 2>&1'
    )
