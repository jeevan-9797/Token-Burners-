# ChainProof API contract v1

The local app exposes Swagger UI at `/docs` and the machine-readable API at `/openapi.json`. Consumers can use the checked-in [OpenAPI document](../contracts/openapi.json) without running the app.

| Method and path | Contracted success | Current behavior |
| --- | --- | --- |
| `GET /health` | `200` with `{"status":"ok"}` | Live process liveness check |
| `POST /v1/scans` | `201` with a `ScanReport` | Valid request returns `501` |
| `GET /v1/scans` | `200` with an array of `ScanReport`, newest first | Valid request returns `501` |
| `GET /v1/scans/{id}` | `200` with a `ScanReport` | `501` |
| `GET /v1/scans/{id}/report.json` | `200` with a `ScanReport` as `application/json` | `501` |
| `GET /v1/scans/{id}/report.sarif` | `200` with SARIF 2.1.0 as `application/sarif+json` | `501` |
| `GET /v1/scans/{id}/comment.md` | `200` with Markdown as `text/markdown` | `501` |

Send JSON such as `{"case_id":"hook"}` to create a scan. `case_id` starts with a lowercase letter and can contain up to 64 lowercase letters, digits, underscores, and hyphens. Scan IDs are opaque. The list endpoint accepts `limit` from 1 to 100 and defaults to 20. A missing scan ID will return `404` on the single-scan and export endpoints once live storage is connected.

Validation failures return `422` with code `VALIDATION_ERROR` and `details` entries containing the input location and message. Unhandled failures return `500` with a generic message. Valid Phase 1 scan requests return this JSON error envelope.

```json
{
  "code": "NOT_IMPLEMENTED",
  "message": "Live scan operations are unavailable in Phase 1.",
  "details": []
}
```

## Report examples

These are synthetic fixtures for local development and tests. Each fixture sets `synthetic` to `true`. Future live reports use `false`.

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

The review fixture now uses `C = 74` to retain the promised rounded result of `51 WARN` under the Phase 2 formula. Its original factors sum to 46.25 under that formula. See the [integration contract](INTEGRATION_CONTRACT.md) for weights, thresholds, and reason codes.
