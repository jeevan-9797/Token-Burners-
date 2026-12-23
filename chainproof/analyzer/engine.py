"""Top-level static analyzer dispatcher across npm and PyPI ecosystems."""

from chainproof.analyzer.diff import diff_snapshots
from chainproof.analyzer.factors import build_detailed_result
from chainproof.analyzer.js_parser import SnapshotParseResult, parse_js_directory
from chainproof.analyzer.manifest import (
    detect_dev_only_exposure,
    parse_metadata,
    parse_package_json,
    parse_pyproject_manifest,
)
from chainproof.analyzer.models import (
    AnalysisMetadata,
    AnalyzerResult,
    ApplicationContext,
    ArtifactPair,
    Ecosystem,
    EvidenceObservation,
)
from chainproof.analyzer.py_parser import PythonSnapshotResult, parse_py_directory
from chainproof.analyzer.reachability import (
    ReachabilityResult,
    analyze_npm_reachability,
    analyze_pypi_reachability,
)
from chainproof.schemas.models import (
    ApplicationCallPath,
    ApplicationLocation,
    ApplicationReachability,
    Coverage,
    Reachability,
)


def _application_result(
    calculated: tuple[AnalyzerResult, list[EvidenceObservation]],
    app: ApplicationContext,
    reachability: ReachabilityResult,
) -> tuple[AnalyzerResult, list[EvidenceObservation]]:
    if not app.report_reachability:
        return calculated
    result, _ = calculated
    # Ignore location data that would not survive the public report contract.
    paths = []
    seen_paths: set[tuple[str, str, int, str, int, str]] = set()
    for path in sorted(
        reachability.locations,
        key=lambda item: (
            item.consumer_file,
            item.consumer_line,
            item.finding.file,
            item.finding.line,
            item.finding.enclosing_symbol,
        ),
    ):
        kind_val = "import" if path.is_import else "call"
        dedup_key = (
            kind_val,
            path.consumer_file,
            path.consumer_line,
            path.finding.file,
            path.finding.line,
            path.finding.enclosing_symbol,
        )
        if dedup_key in seen_paths:
            continue
        try:
            entry = ApplicationCallPath(
                kind=kind_val,
                consumer=ApplicationLocation(path=path.consumer_file, line=path.consumer_line),
                affected=ApplicationLocation(path=path.finding.file, line=path.finding.line),
                affected_function=path.finding.enclosing_symbol,
            )
        except ValueError:
            continue
        seen_paths.add(dedup_key)
        paths.append(entry)
        if len(paths) == 20:
            break
    reach = reachability.reachability
    consumer_supported = reachability.consumer_supported
    if reach == Reachability.INSTALL:
        status = "install"
    elif paths:
        status = "confirmed_static"
    elif reach in {Reachability.UNKNOWN, Reachability.CALL} or not consumer_supported:
        status = "unknown"
    else:
        status = "no_detected_path"
    partial = status == "unknown" or reachability.force_partial or not consumer_supported
    limitations = ["bounded_static_analysis"]
    if partial:
        limitations.append("unresolved_or_unparsed_source")
        result.coverage = Coverage.PARTIAL
    if status == "unknown":
        result.reachability = Reachability.UNKNOWN
        if result.factors is not None:
            result.factors.R = 0
    result.application_reachability = ApplicationReachability(
        status=status,
        coverage=Coverage.PARTIAL if partial else Coverage.COMPLETE,
        limitations=limitations,
        paths=paths,
    )
    if result.factors is not None:
        if status in {"confirmed_static", "install"}:
            result.factors.E = 100
        elif status == "unknown" and any((result.factors.C, result.factors.P, result.factors.O)):
            result.factors.E = 100
    return calculated


def _analyze_npm_detailed(
    pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
) -> tuple[AnalyzerResult, list[EvidenceObservation]]:
    has_old_root = pair.old_root is not None

    old_manifest = parse_package_json(pair.old_root, required=has_old_root)
    new_manifest = parse_package_json(pair.new_root, required=True)

    old_metadata = parse_metadata(
        None if metadata.registry_only else pair.old_root, metadata.old, required=has_old_root
    )
    new_metadata = parse_metadata(
        None if metadata.registry_only else pair.new_root, metadata.new, required=True
    )

    old_js = parse_js_directory(pair.old_root) if has_old_root else SnapshotParseResult()
    new_js = parse_js_directory(pair.new_root)

    diff = diff_snapshots(
        old_root=pair.old_root,
        old_manifest=old_manifest,
        new_manifest=new_manifest,
        old_metadata=old_metadata,
        new_metadata=new_metadata,
        old_findings=old_js.findings,
        new_findings=new_js.findings,
    )

    package_name = new_manifest.name or pair.dependency.package
    reachability = analyze_npm_reachability(
        package_name=package_name,
        new_manifest=new_manifest,
        new_js=new_js,
        diff=diff,
        app_root=app.root,
        application_aware=app.report_reachability,
    )

    dev_only = detect_dev_only_exposure(
        package_name=pair.dependency.package,
        install_path=pair.dependency.install_path,
        app_root=app.root,
        new_metadata=new_metadata,
        ecosystem=Ecosystem.NPM,
    )

    calculated = build_detailed_result(
        has_old_root=has_old_root,
        diff=diff,
        reachability=reachability,
        old_manifest=old_manifest,
        new_manifest=new_manifest,
        old_metadata=old_metadata,
        new_metadata=new_metadata,
        old_js=old_js,
        new_js=new_js,
        dev_only=dev_only,
        registry_only=metadata.registry_only,
    )
    return _application_result(calculated, app, reachability)


def _analyze_pypi_detailed(
    pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
) -> tuple[AnalyzerResult, list[EvidenceObservation]]:
    has_old_root = pair.old_root is not None

    old_py = parse_py_directory(pair.old_root) if has_old_root else PythonSnapshotResult()
    new_py = parse_py_directory(pair.new_root)

    old_manifest = parse_pyproject_manifest(pair.old_root, old_py.hooks)
    new_manifest = parse_pyproject_manifest(pair.new_root, new_py.hooks)

    old_metadata = parse_metadata(
        None if metadata.registry_only else pair.old_root, metadata.old, required=has_old_root
    )
    new_metadata = parse_metadata(
        None if metadata.registry_only else pair.new_root, metadata.new, required=True
    )

    diff = diff_snapshots(
        old_root=pair.old_root,
        old_manifest=old_manifest,
        new_manifest=new_manifest,
        old_metadata=old_metadata,
        new_metadata=new_metadata,
        old_findings=old_py.parse_result.findings,
        new_findings=new_py.parse_result.findings,
    )

    package_name = new_manifest.name or pair.dependency.package
    reachability = analyze_pypi_reachability(
        package_name=package_name,
        new_manifest=new_manifest,
        new_py=new_py.parse_result,
        diff=diff,
        app_root=app.root,
        application_aware=app.report_reachability,
    )

    dev_only = detect_dev_only_exposure(
        package_name=pair.dependency.package,
        install_path=pair.dependency.install_path,
        app_root=app.root,
        new_metadata=new_metadata,
        ecosystem=Ecosystem.PYPI,
    )

    calculated = build_detailed_result(
        has_old_root=has_old_root,
        diff=diff,
        reachability=reachability,
        old_manifest=old_manifest,
        new_manifest=new_manifest,
        old_metadata=old_metadata,
        new_metadata=new_metadata,
        old_js=old_py.parse_result,
        new_js=new_py.parse_result,
        dev_only=dev_only,
        registry_only=metadata.registry_only,
    )
    return _application_result(calculated, app, reachability)


def analyze_detailed(
    pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
) -> tuple[AnalyzerResult, list[EvidenceObservation]]:
    """Run static analysis and return both strict AnalyzerResult and rich observations."""
    ecosystem = pair.dependency.ecosystem
    if ecosystem == Ecosystem.NPM:
        return _analyze_npm_detailed(pair, app, metadata)
    if ecosystem == Ecosystem.PYPI:
        return _analyze_pypi_detailed(pair, app, metadata)
    raise ValueError(f"Unsupported ecosystem: {ecosystem}")


def analyze_npm(
    pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
) -> AnalyzerResult:
    """Statically compare old and new npm dependency snapshots."""
    return _analyze_npm_detailed(pair, app, metadata)[0]


def analyze_pypi(
    pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
) -> AnalyzerResult:
    """Statically compare old and new PyPI dependency snapshots using stdlib ast."""
    return _analyze_pypi_detailed(pair, app, metadata)[0]


def analyze(
    pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
) -> AnalyzerResult:
    """Dispatch static dependency analysis by ecosystem without executing package code."""
    return analyze_detailed(pair, app, metadata)[0]
