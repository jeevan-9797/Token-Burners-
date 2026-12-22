import json
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest
from test_registry_acquisition import Response

from chainproof.registry.advisories import OSVClient, parse_cvss
from chainproof.registry.http import RegistryHTTP
from chainproof.schemas.models import DependencyChange, ScanReport

ROOT = Path(__file__).resolve().parents[1]
V3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
V4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"


@pytest.mark.parametrize(
    ("kind", "vector", "version", "score"),
    [
        ("CVSS_V2", "AV:N/AC:L/Au:N/C:P/I:P/A:P", "2.0", 7.5),
        ("CVSS_V3", V3.replace("3.1", "3.0"), "3.0", 9.8),
        ("CVSS_V3", V3, "3.1", 9.8),
        ("CVSS_V4", V4, "4.0", 10.0),
    ],
)
def test_published_cvss_vector_scores(kind, vector, version, score):
    severity = parse_cvss({"type": kind, "score": vector})
    assert severity is not None
    assert (severity.version, severity.vector, severity.score) == (version, vector, score)
    assert severity.score_source == "calculated_from_published_vector"


@pytest.mark.parametrize(
    "entry",
    [None, {}, {"type": "CVSS_V3", "score": 8.0}, {"type": "CVSS_V4", "score": V3}],
)
def test_unavailable_or_unusable_vector_is_omitted(entry):
    assert parse_cvss(entry) is None


@pytest.mark.parametrize(
    ("reply", "http_status", "expected"),
    [
        ({}, 200, "complete"),
        ({"next_page_token": "page-2"}, 200, "partial"),
        ({"vulns": [{"id": "../unsafe"}]}, 200, "partial"),
        ({"vulns": {}}, 200, "unavailable"),
        ({"status": "error"}, 200, "unavailable"),
        ({}, 302, "unavailable"),
        ({}, 429, "unavailable"),
    ],
)
def test_osv_lookup_status_and_no_redirect(monkeypatch, reply, http_status, expected):
    requests = []

    @contextmanager
    def open_response(self, parts, deadline, body=None):
        assert parts.hostname == "api.osv.dev" and parts.path == "/v1/query"
        requests.append(json.loads(body))
        with Response(
            json.dumps(reply).encode(), http_status, {"Location": "https://example.invalid/"}
        ) as response:
            yield response, response

    monkeypatch.setattr(RegistryHTTP, "_open", open_response)
    change = DependencyChange(
        ecosystem="pypi",
        package="demo-pkg",
        package_id="pypi:demo-pkg",
        old="1.0.0",
        new="1.0.1",
        change="upgrade",
    )
    result = OSVClient().lookup(change)
    assert result.status == expected and not result.advisories
    assert requests == [{"version": "1.0.1", "package": {"name": "demo-pkg", "ecosystem": "PyPI"}}]


def test_legacy_report_omits_added_optional_fields():
    raw = json.loads((ROOT / "contracts/hook.json").read_bytes())
    assert ScanReport.model_validate(raw).model_dump(mode="json") == raw


def test_benchmark_reproduces_committed_measurements():
    previous = json.loads((ROOT / "benchmarks/risk_model_results.json").read_bytes())
    fresh = json.loads(
        subprocess.check_output(
            [sys.executable, "scripts/benchmark_risk_model.py"], cwd=ROOT, timeout=90
        )
    )
    assert previous.pop("timing")["average_scan_ms"] > 0
    assert fresh.pop("timing")["average_scan_ms"] > 0
    assert fresh == previous
