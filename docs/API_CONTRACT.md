# ChainProof API contract v1

The local app exposes Swagger UI at `/docs` and the machine-readable API at `/openapi.json`. Consumers can use the checked-in [OpenAPI document](../contracts/openapi.json) without running the app.

| Method and path | Success |
| --- | --- |
| `GET /health` | `200` with `{"status":"ok"}` |
| `POST /v1/scans` | `201` with a saved `ScanReport` |
| `GET /v1/scans` | `200` with an array of `ScanReport`, newest first |
| `GET /v1/scans/{id}` | `200` with a `ScanReport` |
| `GET /v1/scans/{id}/report.json` | `200` attachment as `application/json` |
| `GET /v1/scans/{id}/report.sarif` | `200` SARIF 2.1.0 attachment as `application/sarif+json` |
| `GET /v1/scans/{id}/comment.md` | `200` Markdown attachment as `text/markdown` |

Send `Content-Type: application/json` and a body such as `{"case_id":"hook"}`. `case_id` starts with a lowercase letter and can contain up to 64 lowercase letters, digits, underscores, and hyphens. A completed ALLOW, WARN, or BLOCK scan returns 201. Save the returned opaque `scan_id` for retrieval and downloads. The list endpoint accepts `limit` from 1 to 100 and defaults to 20.

In configured real mode, post a case ID registered in the server-side catalog. The backend analyzes the prepared snapshots, persists the report in SQLite, and sets `synthetic: false`. The same scan IDs are available after restart when the server reuses the database. Duplicate scan IDs and failed transactions return `503 STORE_UNAVAILABLE`.

Enable fixture mode via `CHAINPROOF_SCAN_MODE=fixture` to use `clean`, `review`, and `hook`. Display a synthetic badge whenever `synthetic` is true. History is per process in fixture mode. Configure `CHAINPROOF_CORS_ORIGINS` with the frontend's exact origin, including scheme and port.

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

The [report schema](../contracts/report.schema.json) covers the complete report and nested dependency, factor, and evidence models. Enums are case-sensitive.

| Enum | Wire values |
| --- | --- |
| Ecosystem | `npm`, `pypi` |
| Decision | `ALLOW`, `WARN`, `BLOCK` |
| Coverage | `complete`, `partial` |
| Reachability | `install`, `call`, `import`, `none`, `unknown` |
| Change | `upgrade`, `downgrade`, `added` |

Risk factors `C`, `P`, `R`, `O`, `E` and the dependency score are integers from 0 to 100. The factors represent dangerous capability, provenance anomaly, reachability, obfuscation, and exposure. Phase 2 changes the meaning of `E` from evidence confidence to exposure. The report wire keys and types are unchanged.

The review fixture uses the agreed factors `C=60, P=0, R=100, O=0, E=100`. The formula yields exactly `51 WARN`. The [integration contract](INTEGRATION_CONTRACT.md) lists weights, thresholds, and reason codes.
