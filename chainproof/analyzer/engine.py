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
    analyze_npm_reachability,
    analyze_pypi_reachability,
)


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
    )

    dev_only = detect_dev_only_exposure(
        package_name=pair.dependency.package,
        install_path=pair.dependency.install_path,
        app_root=app.root,
        new_metadata=new_metadata,
        ecosystem=Ecosystem.NPM,
    )

    return build_detailed_result(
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
    )

    dev_only = detect_dev_only_exposure(
        package_name=pair.dependency.package,
        install_path=pair.dependency.install_path,
        app_root=app.root,
        new_metadata=new_metadata,
        ecosystem=Ecosystem.PYPI,
    )

    return build_detailed_result(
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
