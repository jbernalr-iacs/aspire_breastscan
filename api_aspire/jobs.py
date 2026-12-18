"""Run ASPIRE project scripts as jobman jobs and keep track of them.

A small JSON record per job is kept in ``<project>/outputs/jobs/`` so that the
list of jobs survives a restart of ASPIRE and so that the API only answers for
jobs that ASPIRE itself submitted for that project.

Paths: the job receives the *same absolute path* of the script that ASPIRE sees.
In an EUCAIM VRE this works when the projects live under
``/home/ds/persistent-home`` (mounted at the same path in the job pods); locally
it works because the simulated jobman runs on the same filesystem.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Optional

from jobman_cli import JobmanCLI, JobmanError, validate_job_name

SCRIPTS_SUBDIR = os.path.join("src", "analysis-scripts")
INTERPRETERS = {".py": ["python3"], ".r": ["Rscript"]}
ALLOWED_EXTENSIONS = {".py", ".r", ".qmd"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class JobRecord:
    job_name: str
    project_id: str
    script: str
    args: list[str]
    submitted_at: str
    status: str = "SUBMITTED"
    exit_code: Optional[int] = None
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    errors: list[str] = field(default_factory=list)
    log_file: Optional[str] = None

    @property
    def finished(self) -> bool:
        return self.status in {"SUCCESS", "ERROR", "DELETED"}


class JobStore:
    def __init__(self, project_path: str):
        self.directory = os.path.join(project_path, "outputs", "jobs")

    def _path(self, job_name: str) -> str:
        return os.path.join(self.directory, f"{validate_job_name(job_name)}.json")

    def save(self, record: JobRecord) -> None:
        os.makedirs(self.directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(asdict(record), f, indent=2)
        os.replace(tmp, self._path(record.job_name))

    def get(self, job_name: str) -> Optional[JobRecord]:
        path = self._path(job_name)
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as f:
            return JobRecord(**json.load(f))

    def list(self) -> list[JobRecord]:
        if not os.path.isdir(self.directory):
            return []
        records = []
        for name in sorted(os.listdir(self.directory)):
            if name.endswith(".json"):
                record = self.get(name[: -len(".json")])
                if record:
                    records.append(record)
        return sorted(records, key=lambda r: r.submitted_at, reverse=True)


def new_job_name(script_name: str) -> str:
    stem = re.sub(r"[^a-z0-9]+", "-", os.path.splitext(script_name)[0].lower()).strip("-")
    stem = stem[:16].strip("-") or "script"
    return f"aspire-{stem}-{uuid.uuid4().hex[:8]}"  # <= 36 chars


def script_args(project_path: str, script_name: str) -> list[str]:
    """Validate ``script_name`` and build the command executed by the job."""
    if not script_name or os.path.basename(script_name) != script_name or script_name.startswith("."):
        raise ValueError("Invalid script name.")
    ext = os.path.splitext(script_name)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError("Only .py, .R and .qmd scripts can be run.")
    scripts_dir = os.path.realpath(os.path.join(project_path, SCRIPTS_SUBDIR))
    script_path = os.path.realpath(os.path.join(scripts_dir, script_name))
    if os.path.dirname(script_path) != scripts_dir or not os.path.isfile(script_path):
        raise FileNotFoundError(f"Script '{script_name}' not found in {SCRIPTS_SUBDIR}.")
    if ext == ".qmd":
        # Same invocation used by the existing /api/analysis endpoint.
        return ["quarto", "render", script_path, "--output-dir", "../../outputs"]
    return INTERPRETERS[ext] + [script_path]


class JobService:
    def __init__(self, cli: JobmanCLI, image: Optional[str] = None, flavor: Optional[str] = None):
        self.cli = cli
        self.image = image
        self.flavor = flavor

    @classmethod
    def from_env(cls) -> "JobService":
        cli = JobmanCLI(timeout=float(os.environ.get("ASPIRE_JOBMAN_TIMEOUT", "60")))
        return cls(
            cli,
            image=os.environ.get("ASPIRE_JOB_IMAGE") or None,
            flavor=os.environ.get("ASPIRE_JOB_FLAVOR") or None,
        )

    def submit(self, project_id: str, project_path: str, script_name: str) -> JobRecord:
        args = script_args(project_path, script_name)
        job_name = new_job_name(script_name)
        self.cli.submit(job_name, args, image=self.image, flavor=self.flavor)
        record = JobRecord(
            job_name=job_name,
            project_id=project_id,
            script=script_name,
            args=args,
            submitted_at=_now(),
        )
        JobStore(project_path).save(record)
        return record

    def refresh(self, project_path: str, record: JobRecord) -> JobRecord:
        """Update a record from ``jobman details``; persist the log once finished."""
        if record.finished:
            return record
        status = self.cli.details(record.job_name)
        record.status = status.status
        record.exit_code = status.exit_code
        record.started_at = status.started_at
        record.finished_at = status.finished_at
        record.errors = status.errors
        if record.finished and not record.log_file:
            record.log_file = self._persist_log(project_path, record)
        JobStore(project_path).save(record)
        return record

    def _persist_log(self, project_path: str, record: JobRecord) -> Optional[str]:
        try:
            text = self.cli.logs(record.job_name)
        except JobmanError:
            return None
        logs_dir = os.path.join(project_path, "outputs", "logs")
        os.makedirs(logs_dir, exist_ok=True)
        rel = os.path.join("logs", f"job_{record.job_name}.log")
        with open(os.path.join(project_path, "outputs", rel), "w", encoding="utf-8") as f:
            f.write(f"--- JOB {record.job_name} ({record.script}) - {record.status} ---\n\n")
            f.write(text)
        return rel

    def cancel(self, project_path: str, record: JobRecord) -> JobRecord:
        self.cli.delete(record.job_name)
        record.status = "DELETED"
        JobStore(project_path).save(record)
        return record
