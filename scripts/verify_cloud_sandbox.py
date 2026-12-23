"""Run verified registry comparisons against a pinned Vercel Sandbox snapshot."""

import json
import os
from argparse import ArgumentParser
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from zipfile import ZIP_DEFLATED, ZipFile

from chainproof.application import scan_application
from chainproof.cloud.sandbox import VercelSandboxAnalyzer
from chainproof.config import Settings
from chainproof.registry.workflow import RegistryComparison, RegistryWorkflow
from chainproof.services.sqlite_store import SQLiteReportStore

CASES = (
    ("npm", "is-number", "6.0.0", "7.0.0"),
    ("pypi", "six", "1.16.0", "1.17.0"),
    ("npm", "lodash", "4.17.19", "4.17.20"),
)


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--package", choices=[case[1] for case in CASES])
    parser.add_argument("--application", action="store_true", help="Analyze a consumer ZIP.")
    args = parser.parse_args()
    executor = VercelSandboxAnalyzer(os.environ["CHAINPROOF_CLOUD_SANDBOX_SNAPSHOT_ID"])
    with TemporaryDirectory(prefix="chainproof-cloud-verify-") as temporary:
        store = SQLiteReportStore(Path(temporary) / "verification.sqlite3")
        workflow = RegistryWorkflow(
            Settings(
                _env_file=None,
                analysis_timeout_seconds=42,
                registry_artifact_bytes=8 * 1024 * 1024,
                registry_extracted_bytes=8 * 1024 * 1024,
                advisory_lookup_enabled=True,
            ),
            store,
            analyzer=executor,
        )
        try:
            for ecosystem, package, old, new in CASES:
                if args.package and package != args.package:
                    continue
                case = RegistryComparison(ecosystem=ecosystem, package=package, old=old, new=new)
                started = perf_counter()
                if args.application:
                    archive = BytesIO()
                    with ZipFile(archive, "w", ZIP_DEFLATED) as entries:
                        if ecosystem == "npm":
                            entries.writestr(
                                "package.json", json.dumps({"dependencies": {package: old}})
                            )
                            entries.writestr("app.js", f'import lib from "{package}";\nlib(42);')
                        else:
                            entries.writestr("requirements.txt", f"{package}=={old}\n")
                            entries.writestr(
                                "app.py", f"import {package}\n{package}.text_type(42)\n"
                            )
                    report = scan_application(workflow, case, archive.getvalue())
                else:
                    report = workflow.scan(case.bundle())
                (dependency,) = report.dependencies
                assert report.source_mode == "registry"
                assert dependency.artifacts and all(
                    record.integrity == "verified" for record in dependency.artifacts
                )
                if args.application:
                    assert report.application_source and dependency.application_reachability
                assert store.get(report.scan_id) == report
                print(
                    json.dumps(
                        {
                            "package": package,
                            "duration_ms": round((perf_counter() - started) * 1000),
                            "report": report.model_dump(mode="json"),
                        }
                    ),
                    flush=True,
                )
        finally:
            workflow.close()


if __name__ == "__main__":
    main()
