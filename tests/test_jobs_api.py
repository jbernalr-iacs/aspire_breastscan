"""End-to-end tests of the /api/jobs endpoints with the simulated jobman CLI."""

import importlib
import json
import os
import shutil
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CDM_CONFIG = os.path.join(ROOT, "projects", "breastscan", "docs", "CDM", "cdmb_config.json")
PROJECT_ID = json.load(open(CDM_CONFIG))["uuid"]


@pytest.fixture
def client(tmp_path, monkeypatch, fake_jobman):
    from fastapi.testclient import TestClient

    project = tmp_path / "projects" / "breastscan"
    (project / "docs" / "CDM").mkdir(parents=True)
    shutil.copy(CDM_CONFIG, project / "docs" / "CDM" / "cdmb_config.json")
    scripts = project / "src" / "analysis-scripts"
    scripts.mkdir(parents=True)
    (scripts / "hello.py").write_text("print('hello from ASPIRE job')\n")
    (scripts / "fails.py").write_text("import sys\nprint('about to fail')\nsys.exit(4)\n")
    (scripts / "slow.py").write_text("import time\ntime.sleep(60)\n")
    (scripts / "notes.txt").write_text("not a script")
    (project / "outputs").mkdir()

    monkeypatch.setenv("ASPIRE_PROJECTS_DIR", str(tmp_path / "projects"))
    import main
    importlib.reload(main)
    yield TestClient(main.app), project


def wait_finished(client, job_name, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        job = client.get(f"/api/jobs/{PROJECT_ID}/{job_name}").json()
        if job["status"] in ("SUCCESS", "ERROR"):
            return job
        time.sleep(0.2)
    raise AssertionError("job did not finish")


def test_run_script_as_job(client):
    c, project = client
    r = c.post(f"/api/jobs/{PROJECT_ID}/hello.py")
    assert r.status_code == 200, r.text
    job = r.json()
    assert job["job_name"].startswith("aspire-hello-")
    assert job["args"] == ["python3", str(project / "src" / "analysis-scripts" / "hello.py")]

    done = wait_finished(c, job["job_name"])
    assert done["status"] == "SUCCESS" and done["exit_code"] == 0
    # The log is copied to the project outputs (jobman logs are ephemeral).
    assert done["log_file"] == f"logs/job_{job['job_name']}.log"
    assert "hello from ASPIRE job" in (project / "outputs" / done["log_file"]).read_text()
    assert "hello from ASPIRE job" in c.get(f"/api/jobs/{PROJECT_ID}/{job['job_name']}/logs").text

    listed = c.get(f"/api/jobs/{PROJECT_ID}").json()["jobs"]
    assert [j["job_name"] for j in listed] == [job["job_name"]]


def test_record_survives_restart(client):
    c, project = client
    name = c.post(f"/api/jobs/{PROJECT_ID}/hello.py").json()["job_name"]
    assert (project / "outputs" / "jobs" / f"{name}.json").exists()


def test_failed_job(client):
    c, _ = client
    name = c.post(f"/api/jobs/{PROJECT_ID}/fails.py").json()["job_name"]
    done = wait_finished(c, name)
    assert done["status"] == "ERROR" and done["exit_code"] == 4
    assert "about to fail" in c.get(f"/api/jobs/{PROJECT_ID}/{name}/logs").text


def test_cancel_job(client):
    c, _ = client
    name = c.post(f"/api/jobs/{PROJECT_ID}/slow.py").json()["job_name"]
    r = c.delete(f"/api/jobs/{PROJECT_ID}/{name}")
    assert r.status_code == 200 and r.json()["status"] == "DELETED"
    assert c.get(f"/api/jobs/{PROJECT_ID}/{name}").json()["status"] == "DELETED"


@pytest.mark.parametrize("script,code", [
    ("notes.txt", 400),
    ("missing.py", 404),
    (".hidden.py", 400),
    ("..%2Fsecret.py", 404),
])
def test_invalid_scripts(client, script, code):
    c, _ = client
    assert c.post(f"/api/jobs/{PROJECT_ID}/{script}").status_code == code


def test_unknown_project_and_job(client):
    c, _ = client
    assert c.post("/api/jobs/not-a-project/hello.py").status_code == 404
    assert c.get(f"/api/jobs/{PROJECT_ID}/aspire-unknown-12345678").status_code == 404
    # Names that are not valid jobman names never reach the CLI.
    assert c.get(f"/api/jobs/{PROJECT_ID}/BAD_NAME").status_code == 404


def test_jobman_missing_returns_503(client, monkeypatch):
    c, _ = client
    monkeypatch.setenv("JOBMAN_BIN", "/nonexistent/jobman")
    assert c.post(f"/api/jobs/{PROJECT_ID}/hello.py").status_code == 503


def test_auth_error_returns_502_without_leaking(client, monkeypatch):
    c, _ = client
    monkeypatch.delenv("JOBMAN_SERVICE_API_TOKEN")
    r = c.post(f"/api/jobs/{PROJECT_ID}/hello.py")
    assert r.status_code == 502
    assert "JOBMAN_SERVICE_API_TOKEN" in r.json()["detail"]  # name only, never a value
