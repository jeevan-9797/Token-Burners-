"""End-to-end checks against a real server process, over HTTP, with the documented settings.

The server runs in a temporary directory holding a copy of `.env.example`, so its database is
temporary too. It listens on a free local port and needs no Docker, internet, or frontend tools.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener

import pytest

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_REPORTS = ROOT / "web/src/api/__fixtures__"
DASHBOARD_ORIGIN = "http://localhost:3000"
STARTUP_SECONDS = 20
DOWNLOADS = {
    "report.json": "application/json",
    "report.sarif": "application/sarif+json",
    "comment.md": "text/markdown",
}
EXPECTED = {
    "clean": {
        "decision": "ALLOW",
        "score": 0,
        "factors": {"C": 0, "P": 0, "R": 0, "O": 0, "E": 0},
        "versions": ("1.0.0", "1.0.1"),
        "evidence": [],
        "sarif_levels": [],
    },
    "review": {
        "decision": "WARN",
        "score": 51,
        "factors": {"C": 60, "P": 0, "R": 100, "O": 0, "E": 100},
        "versions": ("1.0.0", "1.0.1"),
        "evidence": [
            (
                "demo_lib/client.py",
                5,
                "new network call via app/main.py -> demo_lib.fetch -> urllib.request.urlopen",
            )
        ],
        "sarif_levels": ["warning"],
    },
    "hook": {
        "decision": "BLOCK",
        "score": 70,
        "factors": {"C": 100, "P": 20, "R": 100, "O": 0, "E": 100},
        "versions": ("1.0.0", "1.0.1"),
        "evidence": [
            ("metadata.json", 3, "repository change"),
            ("package.json", 5, "new install hook"),
        ],
        "sarif_levels": ["error"],
    },
    "hook_fixed": {
        "decision": "ALLOW",
        "score": 0,
        "factors": {"C": 0, "P": 0, "R": 0, "O": 0, "E": 0},
        "versions": ("1.0.1", "1.0.2"),
        "evidence": [],
        "sarif_levels": [],
    },
}

# Never send local requests through a proxy configured on the developer's machine.
_opener = build_opener(ProxyHandler({}))


def call(base, path, body=None):
    """Send a request as the dashboard would. Error statuses are returned, not raised."""
    request = Request(base + path, headers={"Origin": DASHBOARD_ORIGIN})
    if body is not None:
        request.data = json.dumps(body).encode()
        request.add_header("Content-Type", "application/json")
    try:
        response = _opener.open(request, timeout=30)
    except HTTPError as error:
        response = error
    with response:
        return SimpleNamespace(
            status=response.status, headers=response.headers, content=response.read()
        )


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@contextmanager
def running_server(workspace):
    """Run the documented server command in the workspace and always stop that process."""
    environment = {
        name: value for name, value in os.environ.items() if not name.startswith("CHAINPROOF_")
    }
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    log_path = workspace / "server.log"
    with log_path.open("ab") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "chainproof.main:app"]
            + ["--host", "127.0.0.1", "--port", str(port)],
            cwd=workspace,
            env=environment,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + STARTUP_SECONDS
            while True:
                if process.poll() is not None or time.monotonic() > deadline:
                    pytest.fail(f"The server did not start:\n{log_path.read_text()}")
                try:
                    if call(base, "/health").status == 200:
                        break
                except (URLError, OSError):
                    time.sleep(0.1)
            yield base
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def saved_state(base, scan_ids):
    """Read everything a user can retrieve: history, each report, and each download."""
    return SimpleNamespace(
        history=call(base, "/v1/scans"),
        reports={case: call(base, f"/v1/scans/{id}") for case, id in scan_ids.items()},
        downloads={
            (case, name): call(base, f"/v1/scans/{id}/{name}")
            for case, id in scan_ids.items()
            for name in DOWNLOADS
        },
    )


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    """Scan all four demos, then stop the server and start a new one on the same database."""
    workspace = tmp_path_factory.mktemp("server")
    shutil.copyfile(ROOT / ".env.example", workspace / ".env")
    with running_server(workspace) as base:
        health = call(base, "/health")
        scans = {case: call(base, "/v1/scans", {"case_id": case}) for case in EXPECTED}
        unknown_case = call(base, "/v1/scans", {"case_id": "not_a_case"})
        invalid_case = call(base, "/v1/scans", {"case_id": "../hook"})
        missing_scan = call(base, "/v1/scans/not-a-scan")
        statuses = {case: response.status for case, response in scans.items()}
        assert statuses == dict.fromkeys(EXPECTED, 201), {
            case: response.content for case, response in scans.items()
        }
        reports = {case: json.loads(response.content) for case, response in scans.items()}
        scan_ids = {case: report["scan_id"] for case, report in reports.items()}
        before = saved_state(base, scan_ids)
    # Windows can reset a late connection while the terminated socket is being released.
    with pytest.raises((URLError, ConnectionResetError)):
        call(base, "/health")
    with running_server(workspace) as base:
        after = saved_state(base, scan_ids)
    return SimpleNamespace(
        workspace=workspace,
        health=health,
        scans=scans,
        reports=reports,
        errors=[
            (unknown_case, 422, "UNKNOWN_CASE"),
            (invalid_case, 422, "VALIDATION_ERROR"),
            (missing_scan, 404, "SCAN_NOT_FOUND"),
        ],
        before=before,
        after=after,
    )


def test_documented_settings_start_a_server_the_dashboard_can_call(run):
    assert json.loads(run.health.content) == {"status": "ok"}
    for response in (run.health, *run.scans.values()):
        assert response.headers["Access-Control-Allow-Origin"] == DASHBOARD_ORIGIN


def test_errors_have_a_code_and_never_a_verdict(run):
    for response, status, code in run.errors:
        error = json.loads(response.content)
        assert (response.status, error["code"]) == (status, code)
        assert "decision" not in error


@pytest.mark.parametrize("case", EXPECTED)
def test_demo_score_verdict_and_evidence(run, case):
    expected = EXPECTED[case]
    report = run.reports[case]
    assert (report["case_id"], report["synthetic"]) == (case, False)
    assert report["decision"] == expected["decision"]
    (dependency,) = report["dependencies"]
    assert dependency["decision"] == expected["decision"]
    assert dependency["score"] == expected["score"]
    assert dependency["factors"] == expected["factors"]
    assert dependency["coverage"] == "complete"
    change = dependency["dependency"]
    assert (change["old"], change["new"]) == expected["versions"]
    evidence = [(item["path"], item["line"], item["message"]) for item in dependency["evidence"]]
    assert evidence == expected["evidence"]


@pytest.mark.parametrize("case", EXPECTED)
def test_demo_downloads(run, case):
    expected = EXPECTED[case]
    report = run.reports[case]
    for name, media_type in DOWNLOADS.items():
        download = run.before.downloads[case, name]
        assert download.status == 200
        assert download.headers.get_content_type() == media_type
        assert download.headers["Content-Disposition"] == f'attachment; filename="{name}"'

    assert json.loads(run.before.downloads[case, "report.json"].content) == report

    sarif = json.loads(run.before.downloads[case, "report.sarif"].content)
    assert sarif["version"] == "2.1.0"
    (sarif_run,) = sarif["runs"]
    assert sarif_run["properties"]["scanId"] == report["scan_id"]
    assert sarif_run["properties"]["decision"] == expected["decision"]
    assert [result["level"] for result in sarif_run["results"]] == expected["sarif_levels"]
    locations = [
        (
            location["physicalLocation"]["artifactLocation"]["uri"],
            location["physicalLocation"]["region"]["startLine"],
        )
        for result in sarif_run["results"]
        for location in result["locations"]
    ]
    assert locations == [(path, line) for path, line, _ in expected["evidence"]]

    comment = run.before.downloads[case, "comment.md"].content.decode("utf-8")
    assert f"ChainProof scan — {expected['decision']}" in comment
    assert f"score {expected['score']}/100" in comment


def test_history_reports_and_downloads_survive_a_server_restart(run):
    assert (run.workspace / ".chainproof/reports.sqlite3").is_file()
    newest_first = [run.reports[case] for case in reversed(EXPECTED)]
    for state in (run.before, run.after):
        assert state.history.status == 200
        assert json.loads(state.history.content) == newest_first
        for case, response in state.reports.items():
            assert response.status == 200
            assert json.loads(response.content) == run.reports[case]
    for key, download in run.before.downloads.items():
        assert run.after.downloads[key].status == 200
        assert run.after.downloads[key].content == download.content


@pytest.mark.parametrize("case", EXPECTED)
def test_dashboard_sample_report_matches_the_backend(run, case):
    """The dashboard tests rely on these samples, so they must stay true to the real API."""
    sample = json.loads((DASHBOARD_REPORTS / f"{case}.json").read_bytes())
    actual = dict(run.reports[case])
    # The only allowed differences: a new ID per scan, and the samples' fixture-mode demo label.
    assert sample.pop("scan_id") and actual.pop("scan_id")
    assert (sample.pop("synthetic"), actual.pop("synthetic")) == (True, False)
    # The fixture-mode samples predate real-mode standards annotations.
    (saved,) = actual["dependencies"]
    mappings = {item["identifier"]: item for item in saved.pop("security_mappings")}
    risk_review = {"A03:2025", "ID.RA-06", "PW.4.4"} if case in {"hook", "review"} else set()
    assert set(mappings) == {"ID.RA-07"} | risk_review
    assert mappings["ID.RA-07"]["status"] == "partial"
    if risk_review:
        assert all(item in saved["evidence"] for item in mappings["A03:2025"]["evidence"])
        assert len(mappings["A03:2025"]["evidence"]) == len(saved["evidence"])
    assert sample == actual
