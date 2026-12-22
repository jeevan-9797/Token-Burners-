import json
import subprocess
import sys

import pytest

from chainproof.registry import isolation
from chainproof.schemas.models import DependencyChange
from chainproof.services.interfaces import AnalysisMetadata, ApplicationContext, ArtifactPair
from chainproof.services.scan import ScanError


@pytest.fixture
def pair(tmp_path):
    root = tmp_path / "new"
    root.mkdir()
    return ArtifactPair(
        DependencyChange(
            package_id="npm:demo",
            package="demo",
            ecosystem="npm",
            install_path="node_modules/demo",
            change="added",
            old=None,
            new="1.0.0",
        ),
        None,
        root,
    )


def test_worker_startup_restrictions_and_output(monkeypatch, pair):
    invocations = []

    def command(args, data, timeout, limit=isolation.OUTPUT_LIMIT):
        invocations.append(args)
        if "inspect" in args:
            return 0, b"sha256:trustedimage"
        payload = json.loads(data)
        assert payload["has_old"] is False
        assert str(pair.new_root) not in data.decode()
        return 0, json.dumps(
            {
                "coverage": "complete",
                "reachability": "none",
                "new_capabilities": [],
                "evidence": [],
                "factors": {"C": 0, "P": 0, "R": 0, "O": 0, "E": 0},
            }
        ).encode()

    monkeypatch.setattr(isolation, "_command", command)
    worker = isolation.DockerAnalyzer("chainproof-analyzer:local", 1)
    worker.check_ready()
    result = worker.analyze(pair, ApplicationContext(), AnalysisMetadata())
    assert result.factors is not None
    run = invocations[1]
    for option, value in {
        "--network": "none",
        "--user": "65534:65534",
        "--cap-drop": "ALL",
        "--cpus": "1",
        "--memory": "256m",
        "--memory-swap": "256m",
        "--pids-limit": "64",
        "--security-opt": "no-new-privileges",
        "--pull": "never",
    }.items():
        assert run[run.index(option) + 1] == value
    assert "--read-only" in run and "--rm" in run and "--env" not in run
    assert run[run.index("--mount") + 1].endswith("dst=/inputs/new,readonly")
    assert "/var/run/docker.sock" not in " ".join(run[run.index("run") :])


@pytest.mark.parametrize(
    ("mode", "code"),
    [
        ("bad-output", "INVALID_ANALYZER_RESULT"),
        ("timeout", "ANALYSIS_TIMEOUT"),
        ("unavailable", "DOCKER_UNAVAILABLE"),
    ],
)
def test_worker_errors_and_cleanup(monkeypatch, pair, mode, code):
    calls = []

    def command(args, data, timeout, limit=isolation.OUTPUT_LIMIT):
        calls.append(args)
        if "rm" in args:
            return 0, b""
        if mode == "timeout":
            raise subprocess.TimeoutExpired(args, timeout)
        if mode == "unavailable":
            raise FileNotFoundError
        return 0, b"not JSON"

    monkeypatch.setattr(isolation, "_command", command)
    with pytest.raises(ScanError) as exc:
        isolation.DockerAnalyzer("worker:local", 1).analyze(
            pair, ApplicationContext(), AnalysisMetadata()
        )
    assert exc.value.code == code
    if mode != "bad-output":
        assert calls[-1][-3:-1] == ["rm", "--force"]
        assert calls[-1][-1] == calls[0][calls[0].index("--name") + 1]


def test_availability_probe_fails_closed(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(isolation, "_command", missing)
    with pytest.raises(ScanError) as exc:
        isolation.DockerAnalyzer("worker:local", 1).check_ready()
    assert exc.value.code == "DOCKER_UNAVAILABLE"


def test_command_bounds_output():
    with pytest.raises(ScanError) as exc:
        isolation._command([sys.executable, "-c", "print('x' * 4096)"], b"", 5, 64)
    assert exc.value.code == "INVALID_ANALYZER_RESULT"
