"""Run the existing static analyzer in a constrained, local Docker container."""

import json
import logging
import os
import re
import subprocess
from contextlib import suppress
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from threading import Thread
from uuid import uuid4

from pydantic import ValidationError

from chainproof.schemas.models import AnalyzerResult
from chainproof.services.interfaces import AnalysisMetadata, ApplicationContext, ArtifactPair
from chainproof.services.scan import ScanError

logger = logging.getLogger(__name__)
OUTPUT_LIMIT = 512 * 1024
DOCKER_HOST = "npipe:////./pipe/docker_engine" if os.name == "nt" else "unix:///var/run/docker.sock"


def _command(
    command: list[str], payload: bytes, timeout: float, limit: int = OUTPUT_LIMIT
) -> tuple[int, bytes]:
    """Read bounded stdout concurrently; stderr is never returned or logged."""
    with TemporaryFile() as input_file:
        input_file.write(payload)
        input_file.seek(0)
        env = {
            key: value
            for key, value in os.environ.items()
            if key.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT"}
        }
        with subprocess.Popen(
            command,
            stdin=input_file,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        ) as process:
            data = bytearray()
            assert process.stdout is not None

            def read() -> None:
                with suppress(OSError):
                    while chunk := process.stdout.read1(min(65536, limit + 1 - len(data))):
                        data.extend(chunk)
                        if len(data) > limit:
                            with suppress(OSError):
                                process.kill()
                            break

            reader = Thread(target=read, daemon=True)
            reader.start()
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
                raise
            finally:
                reader.join(timeout=2)
            if reader.is_alive() or len(data) > limit:
                raise ScanError("INVALID_ANALYZER_RESULT", "Analyzer output exceeded its limit.")
            return process.returncode, bytes(data)


class DockerAnalyzer:
    def __init__(self, image: str, timeout: float):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9./:@_-]{0,254}", image):
            raise ValueError("Invalid Docker analyzer image.")
        self.image = image
        self.timeout = timeout

    @staticmethod
    def _docker(config: Path) -> list[str]:
        return ["docker", "--host", DOCKER_HOST, "--config", str(config)]

    def check_ready(self) -> None:
        with TemporaryDirectory(prefix="chainproof-docker-") as directory:
            try:
                status, _ = _command(
                    [
                        *self._docker(Path(directory)),
                        "image",
                        "inspect",
                        "--format",
                        "{{.Id}}",
                        self.image,
                    ],
                    b"",
                    min(self.timeout, 5),
                    1024,
                )
            except (OSError, subprocess.TimeoutExpired, ScanError):
                status = 1
        if status != 0:
            raise ScanError(
                "DOCKER_UNAVAILABLE", "The local Docker engine or worker image is unavailable."
            )

    @staticmethod
    def _mount(directory: Path, name: str) -> list[str]:
        source = str(directory.resolve())
        if any(char in source for char in ',"\r\n'):
            raise ScanError("INVALID_BUNDLE", "The workspace path cannot be mounted safely.")
        return ["--mount", f"type=bind,src={source},dst=/inputs/{name},readonly"]

    def _run_args(self, docker: list[str], name: str, mounts: list[str]) -> list[str]:
        return [
            *docker,
            "run",
            "--rm",
            "--interactive",
            "--name",
            name,
            "--pull",
            "never",
            "--network",
            "none",
            "--user",
            "65534:65534",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--memory",
            "256m",
            "--memory-swap",
            "256m",
            "--cpus",
            "1",
            "--pids-limit",
            "64",
            "--log-driver",
            "none",
            *mounts,
            "--entrypoint",
            "/app/.venv/bin/python",
            self.image,
            "-I",
            "-B",
            "-m",
            "chainproof.registry.worker",
        ]

    def analyze(
        self, pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
    ) -> AnalyzerResult:
        name = f"chainproof-scan-{uuid4().hex}"
        mounts = self._mount(pair.new_root, "new")
        if pair.old_root is not None:
            mounts += self._mount(pair.old_root, "old")
        if app.root is not None:
            mounts += self._mount(app.root, "app")
        payload = json.dumps(
            {
                "dependency": pair.dependency.model_dump(mode="json"),
                "has_old": pair.old_root is not None,
                "has_app": app.root is not None,
                "application_reachability": app.report_reachability,
                "old_metadata": metadata.old,
                "new_metadata": metadata.new,
            }
        ).encode()
        if len(payload) > 64 * 1024:
            raise ScanError("INVALID_REGISTRY_METADATA", "Analyzer inputs exceed the input limit.")

        with TemporaryDirectory(prefix="chainproof-docker-") as directory:
            docker = self._docker(Path(directory))
            command = self._run_args(docker, name, mounts)
            completed = False
            try:
                status, output = _command(command, payload, self.timeout)
                completed = status == 0
                if status == 125:
                    raise ScanError("DOCKER_UNAVAILABLE", "The Docker worker could not start.")
                if status != 0:
                    raise ScanError("ANALYZER_FAILED", "The isolated analyzer did not complete.")
            except (FileNotFoundError, PermissionError):
                raise ScanError(
                    "DOCKER_UNAVAILABLE", "The Docker worker could not start."
                ) from None
            except subprocess.TimeoutExpired:
                raise ScanError("ANALYSIS_TIMEOUT", "The isolated analyzer timed out.") from None
            finally:
                if not completed:
                    try:
                        _command([*docker, "rm", "--force", name], b"", 3, 1024)
                    except (OSError, subprocess.TimeoutExpired, ScanError):
                        logger.warning("docker_cleanup_unconfirmed")
        try:
            return AnalyzerResult.model_validate_json(output)
        except ValidationError:
            raise ScanError(
                "INVALID_ANALYZER_RESULT", "The worker returned invalid JSON."
            ) from None
