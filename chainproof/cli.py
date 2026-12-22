import argparse
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import TypeAdapter, ValidationError

from chainproof.config import Settings
from chainproof.exports import report_files
from chainproof.logging import configure_logging
from chainproof.schemas.models import AnalyzerResult, CaseId, ContractModel, Decision, ScanReport
from chainproof.services.development import fixture_service
from chainproof.services.local_cases import resolve_bundle_paths
from chainproof.services.runtime import real_service
from chainproof.services.scan import ScanBundle, ScanError


class FixtureBundle(ContractModel):
    fixture_case: CaseId


BUNDLE_TYPE = TypeAdapter(FixtureBundle | ScanBundle)


def contract_documents() -> dict[str, dict]:
    from chainproof.main import app

    return {
        "report.schema.json": ScanReport.model_json_schema(mode="serialization"),
        "analyzer.schema.json": AnalyzerResult.model_json_schema(mode="serialization"),
        "openapi.json": app.openapi(),
    }


def _scan(path: Path, output: Path) -> int:
    try:
        selection = BUNDLE_TYPE.validate_json((path / "bundle.json").read_bytes())
    except (OSError, ValidationError):
        print(
            "INVALID_BUNDLE: Expected a valid bundle.json.",
            file=sys.stderr,
        )
        return 2
    try:
        settings = Settings()
    except ValidationError:
        print("INVALID_SETTINGS: Scan configuration is invalid.", file=sys.stderr)
        return 2
    configure_logging(settings.log_level)
    if isinstance(selection, FixtureBundle):
        service = fixture_service(settings.analysis_timeout_seconds)
    else:
        if settings.scan_mode != "real":
            print("ANALYZER_UNAVAILABLE: A real bundle requires real scan mode.", file=sys.stderr)
            return 2
        service = real_service(settings)
    try:
        if isinstance(selection, FixtureBundle):
            report = service.scan_case(selection.fixture_case)
        else:
            report = service.scan_bundle(resolve_bundle_paths(selection, path))
        artifacts = report_files(report)
        output.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=output) as staging:
            for filename, contents in artifacts.items():
                (Path(staging) / filename).write_text(contents, encoding="utf-8")
            for filename in artifacts:
                (Path(staging) / filename).replace(output / filename)
    except ScanError as exc:
        print(f"{exc.code}: {exc}", file=sys.stderr)
        return 2
    except OSError:
        print("EXPORT_FAILED: Could not write scan artifacts.", file=sys.stderr)
        return 2
    except Exception:
        print("INTERNAL_ERROR: The scan could not complete.", file=sys.stderr)
        return 2
    finally:
        service.close()
    label = "Synthetic scan" if report.synthetic else "Scan"
    print(f"{label} {report.scan_id}: {report.decision.value}")
    if report.decision == Decision.WARN:
        print("Human review required.")
    return 1 if report.decision == Decision.BLOCK else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="ChainProof developer commands")
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate-contracts", help="Write API and JSON schemas")
    generate.add_argument("--output", type=Path, default=Path("contracts"))
    scan = commands.add_parser("scan", help="Run a local real or synthetic scan bundle")
    scan.add_argument("--bundle", type=Path, required=True)
    scan.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.command == "scan":
        return _scan(args.bundle, args.out)

    args.output.mkdir(parents=True, exist_ok=True)
    for name, document in contract_documents().items():
        (args.output / name).write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return 0
