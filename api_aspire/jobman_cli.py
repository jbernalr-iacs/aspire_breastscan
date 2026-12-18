"""Thin, safe adapter around the ``jobman`` CLI (https://github.com/EUCAIM/jobman).

The behaviour below was checked against the jobman client source
(EUCAIM/jobman, main @ 1aa86ea: usage.md, src/client/index.ts,
src/client/service/DisplayService.ts). Things the adapter relies on:

* ``jobman submit [-i IMAGE] [-r FLAVOR] -j NAME [-e K=V ...] -- ARG ...``
  Everything after ``--`` becomes the container ``args``.
* ``jobman details -j NAME`` prints the JobDetails object with Node's
  ``console.dir`` -> it is *not* JSON (unquoted keys, single-quoted strings).
* ``jobman logs -j NAME`` prints ``----Log begin----`` ... ``----Log end----``
  wrapped in ANSI colour codes.
* ``jobman delete -j NAME``.
* Errors coming from the web service are printed as ``[ERROR] <message>`` on
  stderr **while the process still exits with code 0**. Only argument parsing
  errors exit with a non-zero code. Hence both signals are checked.
* The CLI reads the API token from the environment variable named in its
  settings (``JOBMAN_SERVICE_API_TOKEN`` in the EUCAIM VREs). This module never
  reads, stores or returns that token: the child process simply inherits the
  environment of the VRE session.
* ``details`` echoes the job ``env`` back, so credentials must never be passed
  with ``-e``; :meth:`JobmanCLI.submit` refuses env names that look sensitive.
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
from dataclasses import asdict, dataclass, field
from typing import Mapping, Optional, Sequence

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# jobman SubmitProps: maxLength 36, pattern [a-z0-9]([a-z0-9-]...[a-z0-9])
JOB_NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,34}[a-z0-9])?$")
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SENSITIVE_ENV_RE = re.compile(r"PASSW|SECRET|TOKEN|KEY|CREDENTIAL", re.IGNORECASE)

# EJobStatus in jobman (src/common/model/EJobStatus.ts)
KNOWN_STATUSES = {"PENDING", "PENDING_ERROR", "RUNNING", "SUCCESS", "ERROR", "UNKNOWN"}
FINISHED_STATUSES = {"SUCCESS", "ERROR"}
FAILED_STATUSES = {"ERROR", "PENDING_ERROR"}

LOG_RE = re.compile(r"----Log begin----\n\n(.*)\n----Log end----", re.DOTALL)
ERROR_LINE_RE = re.compile(r"^\s*\[ERROR\]\s*(.*)$", re.MULTILINE)


class JobmanError(Exception):
    """Base class for every failure of the adapter."""


class JobmanNotFound(JobmanError):
    """The jobman executable is not available."""


class JobmanTimeout(JobmanError):
    """The CLI did not answer within the configured timeout."""


class JobmanCommandError(JobmanError):
    """The CLI (or the web service behind it) reported an error."""

    def __init__(self, message: str, returncode: Optional[int] = None):
        super().__init__(message)
        self.returncode = returncode


class JobmanParseError(JobmanError):
    """The CLI answered, but not in the expected format."""


@dataclass
class JobStatus:
    name: str
    status: str
    exit_code: Optional[int] = None
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    errors: list[str] = field(default_factory=list)

    @property
    def finished(self) -> bool:
        return self.status in FINISHED_STATUSES

    @property
    def failed(self) -> bool:
        return self.status in FAILED_STATUSES

    def to_dict(self) -> dict:
        data = asdict(self)
        data.update(finished=self.finished, failed=self.failed)
        return data


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text or "")


def validate_job_name(name: str) -> str:
    if not isinstance(name, str) or not JOB_NAME_RE.match(name):
        raise ValueError(
            "Invalid job name: use 1-36 chars, lowercase letters, digits and '-', "
            "starting and ending with a letter or digit."
        )
    return name


def _js_string(pattern_key: str, text: str) -> Optional[str]:
    """Return the value of ``key: '...'`` / ``key: "..."`` / ``key: null``."""
    m = re.search(
        rf"\b{pattern_key}:\s*(?:'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"|null)", text
    )
    if not m:
        return None
    value = m.group(1) if m.group(1) is not None else m.group(2)
    return value


def parse_details(text: str) -> JobStatus:
    """Parse the ``console.dir`` output of ``jobman details``."""
    clean = strip_ansi(text)
    status_m = re.search(r"\bstatus:\s*'([A-Z_]+)'", clean)
    if not status_m:
        raise JobmanParseError("Unexpected output from 'jobman details': no job status found.")
    status = status_m.group(1)
    if status not in KNOWN_STATUSES:
        raise JobmanParseError(f"Unexpected job status '{status}' from 'jobman details'.")

    exit_m = re.search(r"\bexitCode:\s*(null|-?\d+)", clean)
    exit_code = int(exit_m.group(1)) if exit_m and exit_m.group(1) != "null" else None

    errors: list[str] = []
    errors_m = re.search(r"\berrors:\s*\[(.*?)\]", clean, re.DOTALL)
    if errors_m:
        errors = [a or b for a, b in re.findall(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"", errors_m.group(1))]

    return JobStatus(
        name=_js_string("name", clean) or "",
        status=status,
        exit_code=exit_code,
        created_at=_js_string("createdAt", clean),
        started_at=_js_string("startedAt", clean),
        finished_at=_js_string("finishedAt", clean),
        errors=errors,
    )


def parse_logs(text: str) -> str:
    """Extract the job stdout from the output of ``jobman logs``."""
    clean = strip_ansi(text)
    m = LOG_RE.search(clean)
    if not m:
        raise JobmanParseError("Unexpected output from 'jobman logs': log markers not found.")
    body = m.group(1)
    # console.log joins its arguments with a space and the colour codes were
    # removed, so the payload is surrounded by exactly two spaces.
    if body.startswith("  ") and body.endswith("  "):
        body = body[2:-2]
    return body


class JobmanCLI:
    """Run jobman commands with an argument list (never through a shell)."""

    def __init__(
        self,
        binary: Optional[str] = None,
        timeout: float = 60.0,
        max_concurrent: int = 4,
        settings_path: Optional[str] = None,
    ):
        self.binary = binary or os.environ.get("JOBMAN_BIN", "jobman")
        self.timeout = timeout
        self.settings_path = settings_path
        self._slots = threading.BoundedSemaphore(max_concurrent)

    # ------------------------------------------------------------------ core
    def _run(self, args: Sequence[str], redact: Sequence[str] = ()) -> str:
        cmd = [self.binary]
        if self.settings_path:
            cmd += ["-s", self.settings_path]
        cmd += list(args)
        with self._slots:
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout,
                    stdin=subprocess.DEVNULL,
                    check=False,
                )
            except FileNotFoundError as exc:
                raise JobmanNotFound(f"jobman executable not found: '{self.binary}'") from exc
            except subprocess.TimeoutExpired as exc:
                raise JobmanTimeout(f"jobman '{args[0]}' did not answer in {self.timeout}s") from exc

        out, err = strip_ansi(proc.stdout), strip_ansi(proc.stderr)
        errors = ERROR_LINE_RE.findall(err) + ERROR_LINE_RE.findall(out)
        if proc.returncode != 0 or errors:
            message = "; ".join(e.strip() for e in errors) or err.strip() or out.strip()
            raise JobmanCommandError(self._redact(message or "jobman failed", redact), proc.returncode)
        return out

    @staticmethod
    def _redact(text: str, values: Sequence[str]) -> str:
        for value in values:
            if value:
                text = text.replace(value, "***")
        return text

    # -------------------------------------------------------------- commands
    def version(self) -> str:
        return self._run(["--version"]).strip()

    def submit(
        self,
        job_name: str,
        args: Sequence[str],
        image: Optional[str] = None,
        flavor: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> str:
        validate_job_name(job_name)
        if not args or not all(isinstance(a, str) and a for a in args):
            raise ValueError("A job needs a non-empty list of string arguments.")
        cli_args = ["submit"]
        if image:
            cli_args += ["-i", image]
        if flavor:
            cli_args += ["-r", flavor]
        cli_args += ["-j", job_name]
        env = dict(env or {})
        for key, value in env.items():
            if not ENV_NAME_RE.match(key):
                raise ValueError(f"Invalid environment variable name: '{key}'")
            if SENSITIVE_ENV_RE.search(key):
                raise ValueError(
                    f"Refusing to pass '{key}' to a job: jobman exposes job env values "
                    "in 'jobman details'. Credentials must reach the job another way."
                )
            cli_args += ["-e", f"{key}={value}"]
        cli_args += ["--", *args]
        self._run(cli_args, redact=list(env.values()))
        return job_name

    def details(self, job_name: str) -> JobStatus:
        validate_job_name(job_name)
        return parse_details(self._run(["details", "-j", job_name]))

    def logs(self, job_name: str) -> str:
        validate_job_name(job_name)
        return parse_logs(self._run(["logs", "-j", job_name]))

    def delete(self, job_name: str) -> None:
        validate_job_name(job_name)
        self._run(["delete", "-j", job_name])
