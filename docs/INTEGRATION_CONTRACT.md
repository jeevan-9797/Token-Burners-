# ChainProof integration contract v1

The canonical Pydantic models are in [chainproof/schemas/models.py](../chainproof/schemas/models.py). Python adapters import the protocols and input types from [chainproof/services/interfaces.py](../chainproof/services/interfaces.py). The v1 JSON payloads use the field names and types in the checked-in schemas.

## Scan service and wiring

FastAPI and the CLI use `ScanService`. Its `scan_bundle(bundle)` method validates a Python `ScanBundle`, compares manifests, resolves local directories by package ID, install path and exact version, invokes the analyzer, applies backend policy, and saves one report after successful processing. Stage logs carry an opaque scan ID and elapsed milliseconds.

A bundle specifies `case_id`, `ecosystem`, `base_manifest` and `head_manifest` contents, `snapshots`, and an optional `app_root`. Each `SourceSnapshot` includes `package_id`, `install_path`, `version`, local directory `root`, and optional registry `metadata`. Use absolute paths to unpacked, readable snapshots provided by server-side code. The HTTP request supplies a case ID. Acquisition, extraction, and sandboxing of registry artifacts are outside this phase.

```python
from chainproof.config import Settings
from chainproof.main import create_app

app = create_app(
    Settings(scan_mode="real"),
    analyzer=team_analyzer,
    store=team_report_store,
    cases=lookup_scan_bundle,
)
```

`lookup_scan_bundle(case_id)` returns a validated `ScanBundle` or `None` for an unknown case. Inside fixture mode, `FixtureAnalyzer` reads controlled observations from the packaged demo snapshots. `InMemoryReportStore` keeps copies scoped to one process and loses them on restart. Every fixture response and export identifies its synthetic source. The CLI selects a fixture through an explicit `fixture_case` in `bundle.json`. A real bundle passed to the standalone CLI reports analyzer unavailability until real CLI adapters are wired.

The analysis timeout applies per dependency. A timed-out synchronous analyzer may continue running in its worker until it returns. The service bounds this work to four analyzer workers per process and rejects new analysis when all workers are occupied. Real adapters should enforce their own I/O deadlines and use process isolation where hard cancellation is required. Bundle, analyzer, and storage failures return errors instead of successful partial reports. Partial manifest or analyzer coverage from a completed scan can still produce WARN or BLOCK.

## Package identity

Set `package_id` to the ecosystem plus canonical package name, such as `npm:demo-lib`, `npm:@scope/demo-lib`, or `pypi:demo-lib`. For PyPI, lowercase the name and collapse runs of hyphens, underscores, and periods to one hyphen. Use the registry name, including any scope, for npm. Preserve the display name in `package`.

The pair `(package_id, install_path)` identifies an installed copy. npm paths use project-relative lockfile paths with forward slashes, such as `node_modules/demo-lib` or `node_modules/parent/node_modules/demo-lib`. Separate copies share the package ID and carry distinct paths. A null path represents an unspecified npm location or a PyPI dependency.

Use `old: null` for `added`. Upgrades and downgrades require distinct, nonempty old and new version strings. Producers set the direction using ecosystem-specific version ordering. Pydantic enforces cross-field rules at runtime, including the ecosystem prefix, npm-only install paths, and nullable old versions.

## Dependency comparison

Use `compare_npm_lockfiles(base, head)` for npm or `compare_pypi_requirements(base, head)` for PyPI. Pass manifest contents as text. Both return a `DeltaResult` with validated changes ordered by canonical package name and install path, plus coverage and structured issues. Changes include additions, upgrades, and downgrades. Removals fall outside the v1 change enum.

- npm reads the v3 `packages` map, uses an explicit registry name when present, and compares exact versions by SemVer precedence. Links, unresolved versions, and changes with equal SemVer precedence but different build metadata produce partial coverage. [npm lockfile reference](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/)
- PyPI supports unconditional `name==version` pins, blank lines, and comments. It compares versions using PEP 440. Ranges, wildcard pins, markers, extras, URLs, includes, and other pip-specific forms produce partial coverage and are left unresolved. [Version specifiers](https://packaging.python.org/en/latest/specifications/version-specifiers/) · [Requirements file format](https://pip.pypa.io/en/stable/reference/requirements-file-format/)

The comparators skip a dependency with unresolved version information. When unsupported base syntax could hide an unknown dependency, they suppress additions while retaining comparisons of known pins. Malformed manifests raise `ManifestError` with the input side and available location. The functions parse text without fetching, installing, or running dependencies.

## Analyzer interface

```python
analyze(pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata) -> AnalyzerResult
```

`ArtifactPair` carries the dependency change and unpacked artifact root paths. Set `old_root` to `None` for additions. `ApplicationContext.root` is the application tree when available. `AnalysisMetadata.old` and `.new` carry the corresponding registry metadata mappings when available.

Return coverage, reachability, capability identifiers, evidence, and `factors` as defined by the [analyzer schema](../contracts/analyzer.schema.json). The new field is optional for legacy payload validation. Phase 2 report construction requires all five factors. Use partial coverage for incomplete analysis and unknown reachability when the available inputs cannot establish it. Evidence uses artifact-relative file paths and one-based source lines, with a null line when the source location is unavailable. Jyotir owns the concrete adapter in `analyzer/`.

## Scoring and policy

`evaluate_risk(factors, capabilities=..., coverage=..., technical_failure=...)` returns the original integer factors, exact decimal weighted contributions, rounded score, ordered reason codes, and final decision. The backend sums the contributions and applies round-half-up to the total.

| Factor | Meaning | Weight |
| --- | --- | --- |
| C | Dangerous capability | 35% |
| P | Provenance anomaly | 25% |
| R | Reachability | 20% |
| O | Obfuscation | 10% |
| E | Exposure | 10% |

Scores of 0–39 start at ALLOW, 40–69 at WARN (`REVIEW_SCORE`), and 70–100 at BLOCK (`HIGH_SCORE`). Each of the following conditions sets a WARN floor. BLOCK takes precedence, and the score stays the same.

| Condition | Reason code |
| --- | --- |
| `NEW_HOOK` capability | `NEW_HOOK` |
| `MODIFIED_HOOK` capability | `MODIFIED_HOOK` |
| `NEW_CREDENTIAL_PATH_ACCESS` capability | `NEW_CREDENTIAL_PATH_ACCESS` |
| Both `NEW_NETWORK_ACCESS` and `NEW_ENVIRONMENT_ACCESS` capabilities | `NEW_NETWORK_AND_ENVIRONMENT_ACCESS` |
| Partial analysis coverage | `PARTIAL_COVERAGE` |
| Technical failure | `TECHNICAL_FAILURE` |

`build_dependency_report(dependency, analysis)` computes policy from the structured analyzer result and attaches evidence. Free-text evidence and AI explanations have no policy input. Weighted contributions are available in the Python assessment. Existing report fields retain their shape.

Use `aggregate_decision(reports, coverage=delta.coverage, technical_failure=...)` for the scan. It takes the strictest dependency decision with a WARN floor for partial manifest coverage or a technical failure. An empty, fully analyzed scan can return ALLOW. If parsing fails, the analyzer fails, or factors are missing, the caller must propagate the failure or set `technical_failure=True` to aggregate available reports. A failed comparison or report build supplies no fabricated score.

## Report store interface

```python
save(report: ScanReport) -> None
get(id: str) -> ScanReport | None
list_recent(limit: int = 20) -> list[ScanReport]
```

Use `scan_id` as the persistence key. Save the complete report atomically and replace the report for that ID on repeated writes. Return `None` for a missing ID. Return up to `limit` reports newest first by first save time, with scan ID as a stable tie-breaker. Kushmitha owns the concrete adapter, storage schema, and migrations in `store/`.

## Team handoff

| Owner | Phase 3 handoff |
| --- | --- |
| Jeevan | Wire the real analyzer, store, and case provider through `create_app` and verify end-to-end real mode. |
| Jyotir | Implement the synchronous analyzer protocol against `ArtifactPair` roots. Populate factors and structured capabilities, honor I/O deadlines, and return artifact-relative evidence paths. |
| Tabitha | Run the locked checks and synthetic HTTP/CLI tests in CI. Upload artifacts for completed BLOCK scans, fail technical errors, and route WARN to human review. |
| Hemachandra | Configure the frontend origin and bind the v1 routes. Render synthetic labels, handle WARN review and error bodies, and use the saved scan ID for exports. |
| Kushmitha | Provide a thread-safe `ReportStore` implementation and inject it via `create_app`. Verify atomic writes, round-tripping, newest-first limits, and history across restarts. |
