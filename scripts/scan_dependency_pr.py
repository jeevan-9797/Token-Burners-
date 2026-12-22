"""Evaluate supported lockfile changes in a trusted pull request merge checkout."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from chainproof.registry.workflow import ManifestText
from chainproof.schemas.models import Decision, ScanReport

SUPPORTED = {"package-lock.json": "npm", "requirements.txt": "pypi"}


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], timeout=30)


def changed_pairs(base: str, head: str) -> list[tuple[str, str]]:
    paths = git("diff", "--no-renames", "--diff-filter=M", "--name-only", "-z", base, head, "--")
    return [
        (path, SUPPORTED[Path(path).name])
        for path in map(os.fsdecode, paths.split(b"\0"))
        if Path(path).name in SUPPORTED
    ]


def verdict(exit_code: int, output: Path) -> Decision:
    if exit_code not in (0, 1):
        raise ValueError(f"scan failed with exit {exit_code}")
    for name in ("report.json", "report.sarif", "comment.md"):
        if not (output / name).is_file():
            raise ValueError(f"missing scan artifact: {name}")
    report = ScanReport.model_validate_json((output / "report.json").read_bytes())
    if report.synthetic or report.source_mode != "registry":
        raise ValueError("expected a real registry report")
    if exit_code != (1 if report.decision == Decision.BLOCK else 0):
        raise ValueError("CLI exit code disagrees with the report decision")
    return report.decision


def scan_pair(base: str, head: str, path: str, ecosystem: str, folder: Path) -> Decision:
    folder.mkdir()
    (folder / "path.json").write_text(json.dumps(path) + "\n", encoding="utf-8")
    snapshots = []
    for name, ref in (("base", base), ("head", head)):
        blob = f"{ref}:{path}"
        size = int(git("cat-file", "-s", blob))
        if size > ManifestText:
            raise ValueError("manifest exceeds byte limit")
        snapshot = folder / name
        snapshot.write_bytes(git("cat-file", "blob", blob))
        snapshots.append(snapshot)
    command = [
        sys.executable,
        "-m",
        "chainproof",
        "scan",
        "--base",
        str(snapshots[0]),
        "--head",
        str(snapshots[1]),
        "--ecosystem",
        ecosystem,
        "--out",
        str(folder),
    ]
    env = os.environ | {
        "CHAINPROOF_SCAN_MODE": "real",
        "CHAINPROOF_REGISTRY_ENABLED": "true",
        "CHAINPROOF_REPORT_STORE": "sqlite",
        "CHAINPROOF_REPORT_DB_PATH": str(folder / "reports.sqlite3"),
        "CHAINPROOF_ADVISORY_LOOKUP_ENABLED": "false",
    }
    completed = subprocess.run(command, env=env, check=False, capture_output=True, timeout=240)
    (folder / "scan.log").write_bytes(completed.stdout + completed.stderr)
    return verdict(completed.returncode, folder)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    base = git("rev-parse", "HEAD^1").decode().strip()
    head = git("rev-parse", "HEAD").decode().strip()
    pairs = changed_pairs(base, head)
    if len(pairs) > 10:
        print("Dependency scan limit exceeded. Review and split the manifest changes.")
        return 2
    if not pairs:
        print("No modified existing npm lockfiles or PyPI requirements.txt pairs to scan.")
        return 0
    args.out.mkdir(parents=True, exist_ok=True)
    result = 0
    for index, (path, ecosystem) in enumerate(pairs, start=1):
        try:
            decision = scan_pair(base, head, path, ecosystem, args.out / str(index))
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            # Manifest paths and child output stay in artifacts rather than runner commands.
            (args.out / str(index) / "error.json").write_text(
                json.dumps({"error": str(exc)}) + "\n", encoding="utf-8"
            )
            print(f"Dependency comparison {index}: technical failure.")
            result = 2
            continue
        print(f"Dependency comparison {index}: {decision}.")
        if decision == Decision.WARN:
            print("Human review required even though the scan CLI returned exit 0.")
        if decision != Decision.ALLOW:
            result = max(1, result)
    return result


if __name__ == "__main__":
    raise SystemExit(main())
