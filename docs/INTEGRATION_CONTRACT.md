# ChainProof integration contract v1

The canonical Pydantic models are in [chainproof/schemas/models.py](../chainproof/schemas/models.py). Python adapters import the protocols and input types from [chainproof/services/interfaces.py](../chainproof/services/interfaces.py). The v1 JSON payloads use the field names and types in the checked-in schemas.

## Package identity

Set `package_id` to the ecosystem plus canonical package name, such as `npm:demo-lib`, `npm:@scope/demo-lib`, or `pypi:demo-lib`. For PyPI, lowercase the name and collapse runs of hyphens, underscores, and periods to one hyphen. Use the registry name, including any scope, for npm. Preserve the display name in `package`.

The pair `(package_id, install_path)` identifies an installed copy. npm paths use project-relative lockfile paths with forward slashes, such as `node_modules/demo-lib` or `node_modules/parent/node_modules/demo-lib`. Separate copies share the package ID and carry distinct paths. A null path represents an unspecified npm location or a PyPI dependency.

Use `old: null` for `added`. Upgrades and downgrades require distinct, nonempty old and new version strings. Producers set the direction using ecosystem-specific version ordering. Pydantic enforces cross-field rules at runtime, including the ecosystem prefix, npm-only install paths, and nullable old versions.

## Analyzer interface

```python
analyze(pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata) -> AnalyzerResult
```

`ArtifactPair` carries the dependency change and unpacked artifact root paths. Set `old_root` to `None` for additions. `ApplicationContext.root` is the application tree when available. `AnalysisMetadata.old` and `.new` carry the corresponding registry metadata mappings when available.

Return coverage, reachability, newly introduced capability identifiers, and evidence as defined by the [analyzer schema](../contracts/analyzer.schema.json). Use partial coverage for incomplete analysis and unknown reachability when the available inputs cannot establish it. Evidence uses artifact-relative file paths and one-based source lines, with a null line when the source location is unavailable. The backend owns factor scoring and policy decisions. Jyotir owns the concrete adapter in `analyzer/`.

## Report store interface

```python
save(report: ScanReport) -> None
get(id: str) -> ScanReport | None
list_recent(limit: int = 20) -> list[ScanReport]
```

Use `scan_id` as the persistence key. Save the complete report atomically and replace the report for that ID on repeated writes. Return `None` for a missing ID. Return up to `limit` reports newest first by first save time, with scan ID as a stable tie-breaker. Kushmitha owns the concrete adapter, storage schema, and migrations in `store/`.

## Team handoff

| Owner | Phase 1 handoff |
| --- | --- |
| Jeevan | Own Pydantic models, API, delta and policy modules. Coordinate any shared contract changes and regenerate the snapshots. |
| Jyotir | Implement the `Analyzer` protocol in the teammate-owned module. Use partial coverage and unknown reachability where appropriate. Validate output against the analyzer schema. |
| Tabitha | Use the README verification commands in GitHub Actions. Exercise the documented live health and error responses. Use the synthetic reports to test downstream integrations. |
| Hemachandra | Use OpenAPI for request and response types. Use synthetic reports for UI development and render the API's 501 error separately from empty results. |
| Kushmitha | Implement the `ReportStore` protocol and verify report round-tripping and newest-first ordering. Use the labeled synthetic cases for research and pitch examples. |
