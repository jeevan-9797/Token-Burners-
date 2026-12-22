# ChainProof integration contract v1

The canonical Pydantic models are in [chainproof/schemas/models.py](../chainproof/schemas/models.py). Python adapters import the protocols and input types from [chainproof/services/interfaces.py](../chainproof/services/interfaces.py). The v1 JSON payloads use the field names and types in the checked-in schemas.

## Scan service and wiring

FastAPI and the CLI use `ScanService`. Its `scan_bundle(bundle)` method validates a Python `ScanBundle`, compares manifests, resolves local directories by package ID, install path and exact version, invokes the analyzer, applies backend policy, and saves one report after successful processing. Stage logs carry an opaque scan ID and elapsed milliseconds.

`RegistryWorkflow` uses the same pipeline with a snapshot resolver and isolated analyzer. It resolves each changed pair from official registry metadata, supplies registry-only provenance, and tears down the artifact workspace after analysis. The API exposes exact comparisons through `POST /v1/registry-scans`. Local manifest batches use the CLI. See [registry acquisition](REGISTRY_ACQUISITION.md) and [analyzer isolation](ANALYZER_ISOLATION.md) for the limits and error behavior.

The backend integrates Jyotir's analyzer at `4a46203153a8202762caf88221712e77ae1d2e93` and Kushmitha's SQLite implementation at `63b3aae07f6d0b306af9eb944df998b8b0c5dd64`. Python analysis uses the standard library AST. The npm analyzer uses Tree-sitter and the JavaScript grammar from the locked dependencies. Scan orchestration calls static analysis only. Explanation generation is outside the request and policy path.

| Setting | Configuration |
| --- | --- |
| `CHAINPROOF_SCAN_MODE` | `real` or `fixture` |
| `CHAINPROOF_ANALYZER` | `static` enables the teammate analyzer in real mode. The default is `disabled`. |
| `CHAINPROOF_REPORT_STORE` | `sqlite` uses the configured database path. Set `disabled` to leave storage unconfigured. |
| `CHAINPROOF_REPORT_DB_PATH` | File path for the SQLite database |
| `CHAINPROOF_CASE_DIR` | Root of the server-side bundle catalog |
| `CHAINPROOF_ANALYSIS_TIMEOUT_SECONDS` | Per-dependency deadline, default 10 seconds |
| `CHAINPROOF_CORS_ORIGINS` | JSON array of allowed frontend origins |

The local catalog loads `<case_dir>/<case_id>/bundle.json`. A bundle supplies manifest **contents** and local directories containing unpacked snapshots. Resolve relative snapshot paths and the optional `app_root` against the descriptor's directory. A local path must stay within the case directory after resolution. HTTP clients submit only a case ID. Python callers can use a custom case provider with prevalidated absolute paths.

```json
{
  "case_id": "example",
  "ecosystem": "pypi",
  "base_manifest": "demo-lib==1.0.0\n",
  "head_manifest": "demo-lib==1.0.1\n",
  "snapshots": [
    {"package_id": "pypi:demo-lib", "version": "1.0.0", "root": "base"},
    {"package_id": "pypi:demo-lib", "version": "1.0.1", "root": "head"}
  ],
  "app_root": "app"
}
```

For npm, add the exact lockfile `install_path` to each snapshot and use v3 lockfile contents for both manifests. Pass registry metadata as a snapshot's optional `metadata` object or provide `metadata.json` within the snapshot. The application tree supplies consumer imports and calls for reachability.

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

`lookup_scan_bundle(case_id)` returns a validated `ScanBundle` or `None` for an unknown case. Injected adapters take precedence over configuration in real mode. Inside fixture mode, `FixtureAnalyzer` reads predefined observations and `InMemoryReportStore` loses history on restart. The CLI selects a fixture through an explicit `fixture_case` in `bundle.json`. A real bundle requires the configured static analyzer and SQLite, just like a real HTTP scan.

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

Return coverage, reachability, capability identifiers, evidence, and `factors` as defined by the [analyzer schema](../contracts/analyzer.schema.json). The field remains optional for legacy payload validation. A completed scan requires all five factors. The backend rejects unsafe evidence paths and multiline diagnostic text before applying policy. Use partial coverage for incomplete analysis, including recognized unsupported executable formats such as TypeScript and native extensions. Evidence paths are artifact-relative and lines are one-based, with a null line when unavailable. Registry provenance evidence can have a null line because the source is registry metadata rather than a file in the archive.

Truncated package snapshots produce partial coverage and diagnostic evidence. The analyzer preserves a verified call or install path when other evidence is incomplete. An unestablished path for a detected source capability uses unknown reachability, partial coverage, and `R=0`. The review fixture is backed by a package source change and consumer call in the packaged demo snapshots.

Npm hook evidence identifies the actual lifecycle script through `lifecycle_hook`, SARIF location properties, and the Markdown hook summary. Policy continues to use `NEW_HOOK` and `MODIFIED_HOOK`. Registry provenance fields are compared only when available on both sides of an update. Missing repository or maintainer data produces partial coverage and a diagnostic without adding a provenance anomaly for the gap.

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

Use `scan_id` as the persistence key. Atomically insert the complete report and reject duplicate IDs. Return `None` for a missing ID and up to `limit` reports newest first, with scan ID as a stable tie-breaker. SQLite stores full report JSON and uses a separate connection per operation. Reopen the same file to retrieve existing reports after a restart. Registry fields are optional additions and require no database migration.

## Team handoff

| Owner | Phase 5 handoff |
| --- | --- |
| Jeevan | Verify the actual Docker image and both live comparisons on a Docker-enabled host. |
| Jyotir | Keep the worker result structured and static. Review null locations for registry provenance, no-consumer reachability, and partial coverage for unsupported source. |
| Tabitha | Run the locked offline suite in CI. Add a Docker-enabled job for both live comparison examples and preserve artifacts and stage timings. |
| Hemachandra | Use the new registry comparison endpoint for exact versions and keep case IDs on the existing endpoint. Display source mode and verified integrity separately from publisher trust. |
| Kushmitha | Confirm that optional artifact records and coverage survive storage and retrieval as part of the full report JSON. |
