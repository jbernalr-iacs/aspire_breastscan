"""Unit tests for the jobman adapter, using the simulated CLI in tools/fake-jobman."""

import os
import stat
import time

import pytest

from jobman_cli import (
    JobmanCLI,
    JobmanCommandError,
    JobmanNotFound,
    JobmanParseError,
    JobmanTimeout,
    parse_details,
    parse_logs,
)

# Output captured in the format printed by the real client (console.dir).
REAL_DETAILS_SAMPLE = """{
  name: 'jdoe-aspire-migrate-1a2b3c4d',
  uid: 'f2c1',
  status: 'ERROR',
  createdAt: '2026-12-18T10:00:00.000Z',
  position: 0,
  flavor: 'no-gpu',
  exitCode: 2,
  startedAt: '2026-12-18T10:00:05.000Z',
  finishedAt: '2026-12-18T10:00:09.000Z',
  executionDuration: 4,
  errors: [ 'BackoffLimitExceeded', "Job has reached the specified backoff limit" ],
  user: 'jdoe',
  env: [ { name: 'FOO', value: 'bar' } ],
  host: { serverName: null, user: null, uid: null, gid: null },
  resources: { usage: null }
}
"""


def wait_for(cli, name, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        status = cli.details(name)
        if status.finished:
            return status
        time.sleep(0.2)
    raise AssertionError(f"job {name} did not finish in {timeout}s")


# ----------------------------------------------------------------- parsing
def test_parse_details_real_format():
    st = parse_details(REAL_DETAILS_SAMPLE)
    assert st.name == "jdoe-aspire-migrate-1a2b3c4d"
    assert st.status == "ERROR" and st.failed and st.finished
    assert st.exit_code == 2
    assert st.finished_at == "2026-12-18T10:00:09.000Z"
    assert st.errors == ["BackoffLimitExceeded", "Job has reached the specified backoff limit"]


def test_parse_details_running_without_exit_code():
    st = parse_details("{\n  name: 'x',\n  status: 'RUNNING',\n  exitCode: null,\n  errors: []\n}")
    assert st.status == "RUNNING" and not st.finished and st.exit_code is None


@pytest.mark.parametrize("text", ["", "<<garbage>>", "{ status: 'WEIRD' }"])
def test_parse_details_malformed(text):
    with pytest.raises(JobmanParseError):
        parse_details(text)


def test_parse_logs_strips_markers_and_colours():
    raw = "----Log begin----\n\n \x1b[36m line 1\nline 2\n \x1b[0m \n----Log end----\n"
    assert parse_logs(raw) == "line 1\nline 2\n"


def test_parse_logs_malformed():
    with pytest.raises(JobmanParseError):
        parse_logs("no markers here")


# ------------------------------------------------- against the simulated CLI
def test_submit_success_and_logs(fake_jobman):
    cli = JobmanCLI(timeout=10)
    name = cli.submit("t-ok", ["python3", "-c", "print('hello job')"], flavor="no-gpu")
    st = wait_for(cli, name)
    assert st.status == "SUCCESS" and st.exit_code == 0 and not st.failed
    assert cli.logs(name) == "hello job\n"


def test_failed_execution_reports_exit_code(fake_jobman):
    cli = JobmanCLI(timeout=10)
    cli.submit("t-fail", ["python3", "-c", "import sys; print('boom'); sys.exit(3)"])
    st = wait_for(cli, "t-fail")
    assert st.status == "ERROR" and st.failed and st.exit_code == 3
    assert "boom" in cli.logs("t-fail")


def test_pending_then_running(fake_jobman, monkeypatch):
    monkeypatch.setenv("FAKE_JOBMAN_PENDING_SECONDS", "1.5")
    cli = JobmanCLI(timeout=10)
    cli.submit("t-pend", ["python3", "-c", "import time; time.sleep(1)"])
    assert cli.details("t-pend").status == "PENDING"
    assert wait_for(cli, "t-pend").status == "SUCCESS"


def test_auth_error_is_detected_even_with_exit_code_0(fake_jobman, monkeypatch):
    monkeypatch.delenv("JOBMAN_SERVICE_API_TOKEN")
    with pytest.raises(JobmanCommandError) as exc:
        JobmanCLI(timeout=10).details("t-any")
    assert "JOBMAN_SERVICE_API_TOKEN" in str(exc.value)
    assert exc.value.returncode == 0


def test_unknown_job_is_an_error(fake_jobman):
    with pytest.raises(JobmanCommandError, match="not found"):
        JobmanCLI(timeout=10).details("does-not-exist")


def test_cancel_running_job(fake_jobman):
    cli = JobmanCLI(timeout=10)
    cli.submit("t-long", ["python3", "-c", "import time; time.sleep(60)"])
    deadline = time.time() + 10
    while cli.details("t-long").status != "RUNNING":
        assert time.time() < deadline
        time.sleep(0.1)
    cli.delete("t-long")
    with pytest.raises(JobmanCommandError):
        cli.details("t-long")


def test_timeout(fake_jobman, monkeypatch):
    monkeypatch.setenv("FAKE_JOBMAN_DELAY", "3")
    with pytest.raises(JobmanTimeout):
        JobmanCLI(timeout=0.5).details("t-any")


def test_malformed_output(fake_jobman, monkeypatch):
    cli = JobmanCLI(timeout=10)
    cli.submit("t-mal", ["python3", "-c", "pass"])
    monkeypatch.setenv("FAKE_JOBMAN_MALFORMED", "1")
    with pytest.raises(JobmanParseError):
        cli.details("t-mal")
    with pytest.raises(JobmanParseError):
        cli.logs("t-mal")


def test_binary_missing(monkeypatch):
    monkeypatch.setenv("JOBMAN_BIN", "/nonexistent/jobman")
    with pytest.raises(JobmanNotFound):
        JobmanCLI().details("t-any")


def test_argument_errors_exit_non_zero(fake_jobman):
    with pytest.raises(JobmanCommandError) as exc:
        JobmanCLI(timeout=10)._run(["details", "--bogus"])
    assert exc.value.returncode == 1


# ------------------------------------------------------------- safety rules
@pytest.mark.parametrize("name", ["", "UPPER", "-start", "end-", "a" * 37, "with_underscore", "../x"])
def test_invalid_job_names_are_rejected(name):
    with pytest.raises(ValueError):
        JobmanCLI(binary="/bin/false").submit(name, ["true"])


@pytest.mark.parametrize("key", ["SHARED_DB_PASSWORD", "JOBMAN_SERVICE_API_TOKEN", "MY_SECRET", "api_key"])
def test_sensitive_env_is_refused(key):
    with pytest.raises(ValueError, match="Refusing"):
        JobmanCLI(binary="/bin/false").submit("t-env", ["true"], env={key: "x"})


def test_env_values_are_redacted_from_errors(tmp_path):
    stub = tmp_path / "jobman"
    stub.write_text('#!/bin/sh\necho " [ERROR]  could not submit with args: $*" >&2\n')
    stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
    with pytest.raises(JobmanCommandError) as exc:
        JobmanCLI(binary=str(stub)).submit("t-red", ["true"], env={"PATIENT_COHORT": "very-private-value"})
    assert "very-private-value" not in str(exc.value)
    assert "***" in str(exc.value)


def test_no_shell_is_used(fake_jobman, tmp_path):
    marker = tmp_path / "pwned"
    cli = JobmanCLI(timeout=10)
    # If a shell interpreted the arguments, the marker file would be created.
    cli.submit("t-shell", ["python3", "-c", "print('safe')", f"; touch {marker}"])
    wait_for(cli, "t-shell")
    assert not marker.exists()
