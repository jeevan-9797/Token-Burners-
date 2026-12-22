import argparse
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from pydantic import TypeAdapter, ValidationError

from chainproof.config import Settings
from chainproof.exports import report_files
from chainproof.logging import configure_logging
from chainproof.registry.workflow import ManifestText, RegistryWorkflow
from chainproof.schemas.models import (
    AnalyzerResult,
    CaseId,
    ContractModel,
    Decision,
    Ecosystem,
    ScanReport,
)
from chainproof.services.development import fixture_service
from chainproof.services.local_cases import resolve_bundle_paths
from chainproof.services.runtime import configured_store, real_service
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


def _scan_bundle(path: Path, settings: Settings) -> ScanReport:
    try:
        selection = BUNDLE_TYPE.validate_json((path / "bundle.json").read_bytes())
    except (OSError, ValidationError):
        raise ScanError("INVALID_BUNDLE", "Expected a valid bundle.json.") from None
    if isinstance(selection, FixtureBundle):
        service = fixture_service(settings.analysis_timeout_seconds)
    else:
        if settings.scan_mode != "real":
            raise ScanError("ANALYZER_UNAVAILABLE", "A real bundle requires real scan mode.")
        service = real_service(settings)
    try:
        if isinstance(selection, FixtureBundle):
            return service.scan_case(selection.fixture_case)
        return service.scan_bundle(resolve_bundle_paths(selection, path))
    finally:
        service.close()


def _read_manifest(path: Path) -> str:
    try:
        with path.open("rb") as file:
            data = file.read(ManifestText + 1)
        if len(data) > ManifestText:
            raise ScanError("SCAN_LIMIT", "A manifest exceeds the byte limit.")
        return data.decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        raise ScanError("INVALID_MANIFEST", "A UTF-8 manifest could not be read.") from None


def _scan_registry(args: argparse.Namespace, settings: Settings) -> ScanReport:
    if not settings.registry_enabled or settings.scan_mode != "real":
        raise ScanError(
            "REGISTRY_DISABLED", "Registry scans require explicit real-mode configuration."
        )
    bundle = ScanBundle(
        case_id="registry",
        ecosystem=args.ecosystem,
        base_manifest=_read_manifest(args.base),
        head_manifest=_read_manifest(args.head),
        app_root=args.app,
    )
    workflow = RegistryWorkflow(settings, configured_store(settings))
    try:
        return workflow.scan(bundle)
    finally:
        workflow.close()


def _run_scan(args: argparse.Namespace) -> int:
    try:
        settings = Settings()
    except ValidationError:
        print("INVALID_SETTINGS: Scan configuration is invalid.", file=sys.stderr)
        return 2
    configure_logging(settings.log_level)
    try:
        report = (
            _scan_bundle(args.bundle, settings) if args.bundle else _scan_registry(args, settings)
        )
        artifacts = report_files(report)
        output = args.out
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
    scan = commands.add_parser("scan", help="Scan a bundle or exact dependency manifests")
    sources = scan.add_mutually_exclusive_group(required=True)
    sources.add_argument("--bundle", type=Path)
    sources.add_argument("--base", type=Path)
    scan.add_argument("--head", type=Path)
    scan.add_argument("--ecosystem", type=Ecosystem, choices=list(Ecosystem))
    scan.add_argument(
        "--app", type=Path, help="Optional consumer source directory for registry scans"
    )
    scan.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.command == "scan":
        if args.base is not None and (args.head is None or args.ecosystem is None):
            scan.error("--base requires --head and --ecosystem")
        if args.bundle is not None and any((args.head, args.ecosystem, args.app)):
            scan.error("--head, --ecosystem and --app require --base")
        return _run_scan(args)

    args.output.mkdir(parents=True, exist_ok=True)
    for name, document in contract_documents().items():
        (args.output / name).write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return 0
