# ChainProof API contract v1

The local app exposes Swagger UI at `/docs` and the machine-readable API at `/openapi.json`. Consumers can use the checked-in [OpenAPI document](../contracts/openapi.json) without running the app.

| Method and path | Success |
| --- | --- |
| `GET /health` | `200` with `{"status":"ok"}` |
| `POST /v1/scans` | `201` with a saved `ScanReport` |
| `POST /v1/registry-scans` | `201` with a saved isolated registry `ScanReport` |
| `GET /v1/scans` | `200` with an array of `ScanReport`, newest first |
| `GET /v1/scans/{id}` | `200` with a `ScanReport` |
| `GET /v1/scans/{id}/report.json` | `200` attachment as `application/json` |
| `GET /v1/scans/{id}/report.sarif` | `200` SARIF 2.1.0 attachment as `application/sarif+json` |
| `GET /v1/scans/{id}/comment.md` | `200` Markdown attachment as `text/markdown` |

Send `Content-Type: application/json` and a body such as `{"case_id":"hook"}`. `case_id` starts with a lowercase letter and can contain up to 64 lowercase letters, digits, underscores, and hyphens. A completed ALLOW, WARN, or BLOCK scan returns 201. Save the returned opaque `scan_id` for retrieval and downloads. The list endpoint accepts `limit` from 1 to 100 and defaults to 20.

In configured real mode, post a case ID registered in the server-side catalog. Enable `CHAINPROOF_DEMO_CASES_ENABLED=true` to register `clean`, `review`, `hook`, and `hook_fixed` alongside custom prepared cases. The setting defaults to disabled. The static analyzer reads packaged and custom prepared snapshots. Both have `synthetic: false` and omit the registry source marker. Registry scans on the same instance use Docker and set `source_mode: "registry"`.

An explicitly injected case provider replaces the configured catalog. Otherwise, the server tries `CHAINPROOF_CASE_DIR` first and uses the enabled packaged catalog only when the local descriptor is absent. An invalid or unreadable descriptor returns its existing error. With a catalog configured, a case ID absent from all applicable providers returns `422 UNKNOWN_CASE`.

Both real-mode routes persist to the same SQLite database and appear together in `GET /v1/scans`. The same scan IDs are available after restart when the server reuses the database. Duplicate scan IDs and failed transactions return `503 STORE_UNAVAILABLE`.

Fixture mode still exposes the four IDs, labels their reports `synthetic: true`, and keeps history in memory per process.

## Registry scans

Use `CHAINPROOF_SCAN_MODE=real`, configured SQLite, a local Docker analyzer image, and `CHAINPROOF_REGISTRY_ENABLED=true`. Send `POST /v1/registry-scans` with `Content-Type: application/json` and these fields.

| Request field | Contract |
| --- | --- |
| `ecosystem` | Required. `npm` or `pypi`. |
| `package` | Required. Registry package name, including scope for scoped npm packages. The server normalizes PyPI distribution names. |
| `old` | Exact base version string, or `null` for an addition. Omission also means addition. |
| `new` | Required exact target version string. Ranges and tags such as `latest` return `422`. |

The request allows only these fields.

```json
{"ecosystem":"npm","package":"is-number","old":"6.0.0","new":"7.0.0"}
```

The request is synchronous. HTTP `201` returns the saved `ScanReport` for ALLOW, WARN, and BLOCK. Its top-level fields are `schema_version: "1.0"`, `scan_id`, `case_id: "registry"`, `synthetic: false`, `source_mode: "registry"`, `coverage`, `decision`, and `dependencies`. A single-package comparison normally returns one dependency. A completed comparison can have an empty `dependencies` array when the delta yields no resolved changes.

Each dependency entry includes `dependency` (package identity, `old`, `new`, and change kind), `coverage`, `reachability`, `factors`, `score`, `decision`, `reasons`, and `evidence`. Registry entries also include `new_capabilities`, `severity`, `remediation`, and `artifacts`. Artifact records identify the exact version, `sha256`, `integrity`, `verified_against`, and `source` host. For an addition, the artifact list contains the new version only. See the [report schema](../contracts/report.schema.json) for complete field definitions.

## Frontend integration

1. Configure `CHAINPROOF_CORS_ORIGINS` as a JSON array containing the UI's exact origin, including scheme and port. Point the UI's API base URL at the running backend.
2. On the combined real-mode server, send `POST /v1/scans` with `{"case_id":"hook"}` for the demo and `{"case_id":"hook_fixed"}` for the corrected comparison. Send the exact package comparison form to `POST /v1/registry-scans` on that same server.
3. On `201`, render the returned scan and dependency decisions and keep `scan_id`. Use `GET /v1/scans/{id}` for the detail page and `GET /v1/scans/{id}/report.json` for the JSON download. Render other statuses as an `ErrorResponse`, including `503 DOCKER_UNAVAILABLE`. A technical failure has no scan decision.
4. Treat `dependency.explanation` as optional on each item of `report.dependencies`. Render `summary` and `action` as plain text. An older report can omit the explanation. Display the policy badge using `decision`.

```json
{
  "summary": "No new capabilities or provenance changes were detected.",
  "action": "Continue normal dependency review and monitoring.",
  "source": "template"
}
```

The template summarizes the dependency's existing validated analyzer results. The action follows the final scan decision, including on a dependency whose own decision differs. The backend stores this object with the report. For source badges, use `synthetic: true` for fixtures and `source_mode: "registry"` for registry scans. Other reports represent prepared local snapshots.

## Registry errors

Registry-specific errors use the same envelope.

| Status | Codes |
| --- | --- |
| 404 | `PACKAGE_OR_VERSION_NOT_FOUND` |
| 422 | `VALIDATION_ERROR`, `INVALID_PACKAGE_VERSION`, `UNSUPPORTED_DISTRIBUTION`, `SCAN_LIMIT` |
| 429 | `REGISTRY_BUSY`, `REGISTRY_RATE_LIMITED` |
| 502 | `REGISTRY_UNAVAILABLE`, `INVALID_REGISTRY_METADATA`, `UNSAFE_REGISTRY_URL`, `MISSING_INTEGRITY`, `INTEGRITY_MISMATCH`, `ARTIFACT_TOO_LARGE`, `ARCHIVE_LIMIT`, `UNSAFE_ARCHIVE`, `MALFORMED_ARCHIVE` |
| 503 | `REGISTRY_DISABLED`, `DOCKER_UNAVAILABLE`, `STORE_UNAVAILABLE` |
| 504 | `REGISTRY_TIMEOUT`, `ANALYSIS_TIMEOUT` |

An ALLOW, WARN, or BLOCK decision is issued only for a completed report. Technical errors use the error envelope and leave scan history unchanged. A detected lifecycle script has install reachability. When a new source capability lacks a traceable consumer path, reachability is `unknown`, coverage is `partial`, and `R=0`. A verified direct call can produce `call` with `R=100`.

## Shared errors

Error responses use `ErrorResponse`. Check HTTP status independently from the scan decision.

| Status | Codes |
| --- | --- |
| 404 | `SCAN_NOT_FOUND` |
| 422 | `VALIDATION_ERROR`, `UNKNOWN_CASE`, `INVALID_BUNDLE`, `INVALID_MANIFEST`, `MISSING_SNAPSHOT` |
| 500 | `ANALYZER_FAILED`, `INVALID_ANALYZER_RESULT`, `MISSING_RISK_FACTORS`, `INTERNAL_ERROR` |
| 503 | `ANALYZER_UNAVAILABLE`, `STORE_UNAVAILABLE`, `CASE_PROVIDER_UNAVAILABLE` |
| 504 | `ANALYSIS_TIMEOUT` |

```json
{
  "code": "SCAN_NOT_FOUND",
  "message": "Scan not found.",
  "details": []
}
```

## Report examples

These synthetic fixtures for local development and tests set `synthetic` to `true`. Real reports derive their findings and scores from the supplied snapshot pair.

| Fixture | Dependency score and decision |
| --- | --- |
| [hook](../contracts/hook.json) | 70 BLOCK |
| [clean](../contracts/clean.json) | 0 ALLOW |
| [review](../contracts/review.json) | 51 WARN |
| `hook_fixed` | 0 ALLOW |

`hook_fixed` compares the flagged npm `demo-lib` 1.0.1 with corrected 1.0.2. The corrected release removes the install hook and retains the same repository metadata. The analyzer and policy engine compute the score from these snapshots.

The [report schema](../contracts/report.schema.json) covers the complete report and nested dependency, factor, and evidence models. Enums are case-sensitive.

| Enum | Wire values |
| --- | --- |
| Ecosystem | `npm`, `pypi` |
| Decision | `ALLOW`, `WARN`, `BLOCK` |
| Coverage | `complete`, `partial` |
| Reachability | `install`, `call`, `import`, `none`, `unknown` |
| Change | `upgrade`, `downgrade`, `added` |

Risk factors `C`, `P`, `R`, `O`, `E` and the dependency score are integers from 0 to 100. The factors represent dangerous capability, provenance anomaly, reachability, obfuscation, and exposure. Phase 2 changes the meaning of `E` from evidence confidence to exposure.

The review fixture mirrors the packaged PyPI snapshot and consumer call to `urllib.request.urlopen`. It has complete coverage and call reachability. Its factors are `C=60, P=0, R=100, O=0, E=100` and yield exactly `51 WARN`.

Evidence can include an optional `lifecycle_hook` value such as `install`, `preinstall`, or `postinstall`. This identifies the detected script name without disclosing its command. Legacy evidence can omit this field. [Integration contract](INTEGRATION_CONTRACT.md)

## Optional standards and advisory fields

Every dependency report can include `security_mappings`, an array of framework associations. Render the `framework`, `identifier`, `title`, and `status` together. The `justification`, `evidence`, and `supporting_signals` explain the association, and `reference_url` links to the official source. Synthetic fixtures and historical reports can omit the field. A registry `502 INTEGRITY_MISMATCH` error can include the A08 mapping in the top-level error envelope. It carries no scan ID or completed report.

Registry requests still use `POST /v1/registry-scans` and the existing body. For example, `{"ecosystem":"npm","package":"lodash","old":"4.17.19","new":"4.17.20"}`. Enable `CHAINPROOF_ADVISORY_LOOKUP_ENABLED=true` on the server to add `dependencies[i].advisory_lookup` to the existing HTTP 201 response. Keep rendering the scan badge from `decision` and review priority from `score`. Display OSV findings in the dependency's known-vulnerabilities section, even on an ALLOW decision.

| Lookup value | Display |
| --- | --- |
| Omitted | Advisory lookup was disabled, inapplicable, or absent on a historical report |
| `complete` with an empty list | OSV returned no active matches for this exact version |
| `partial` | Returned results may be incomplete |
| `unavailable` | OSV data could not be retrieved or interpreted |

The advisory list gives IDs, affected package/version, and `cvss` entries when available. An empty `cvss` array means severity data is unavailable. JSON retrieval, history and download retain all fields. SARIF preserves dependency metadata under `runs[].properties.dependencyContext`. Markdown adds standards IDs and advisory status and severities. [CVSS integration](CVSS_INTEGRATION.md) · [Standards mapping](SECURITY_STANDARDS_MAPPING.md)
