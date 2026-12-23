# API coverage matrix

The audit uses the OpenAPI document served by the app to validate observed status codes, content types and response bodies. Existing contract-drift tests compare that document with the checked-in OpenAPI and JSON Schemas. Live infrastructure failures use controlled regression tests where reproducing them against public services would be unreliable.

| Endpoint | Purpose and observed checks | Frontend use | Evidence |
| --- | --- | --- | --- |
| GET `/health` | 200 with the liveness schema | Infrastructure | HTTP contract and Chromium server startup |
| GET `/openapi.json`, `/docs`, `/redoc` | OpenAPI and both documentation pages serve successfully | Developer tooling | HTTP contract and contract-drift tests |
| POST `/v1/scans` | 201 for four real prepared cases. 422 for missing or malformed JSON and unknown case. Concurrent requests persist unique IDs. | Demo chooser and corrected scan | HTTP contract, real-server tests, Chromium |
| POST `/v1/registry-scans` | 201 with a real isolated scan. 422 on invalid inputs, 404 on absent upstream release, 503 when disabled or Docker unavailable. Controlled tests cover upstream/worker errors, concurrency and timeouts. | Registry form, loading and error states | Registry workflow and acquisition tests, Docker job, Chromium |
| GET `/v1/scans` | 200 with newest-first reports, 422 for an invalid limit. Failed submissions leave history unchanged. | History page | HTTP contract, SQLite and real-server tests |
| GET `/v1/scans/{id}` | 200 for a stored report, 404 for missing ID. Data survives restart. | Report page and direct navigation | HTTP contract, real-server tests, Chromium |
| GET `/v1/scans/{id}/report.json` | 200 attachment matches persisted report. 404 for missing ID. | JSON download | HTTP contract and Chromium |
| GET `/v1/scans/{id}/report.sarif` | 200 SARIF with stored scan ID and expected warning/error locations. 404 for missing ID. | SARIF download | HTTP contract, export tests, Chromium |
| GET `/v1/scans/{id}/comment.md` | 200 Markdown attachment with the actual verdict. 404 for missing ID. | PR comment download | HTTP contract, export tests, Chromium |

Global coverage includes schema validation, malformed input handling, typed integrity and unavailable errors, analyzer failures, and one SQLite connection per operation. The registry workflow's optional OSV request is independently bounded and its failure never creates a severity estimate or changes an existing policy decision. Timing and registry evidence are tracked in [Live registry verification](LIVE_REGISTRY_VERIFICATION.md).
