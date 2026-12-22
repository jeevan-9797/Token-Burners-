# ChainProof

ChainProof is a software supply-chain security platform from Team Token Burners. It is designed to compare npm and PyPI dependency versions and return an ALLOW, WARN, or BLOCK decision based on newly introduced capabilities, provenance, and reachability.

The FastAPI service and CLI compare dependency manifests, analyze prepared npm and PyPI source snapshots, apply risk policy, and save completed reports in SQLite.

## Setup and startup

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and run these commands from the repository root.

```powershell
uv python install 3.11
uv sync --locked --python 3.11
Copy-Item .env.example .env
uv run --locked uvicorn chainproof.main:app --host 127.0.0.1 --port 8000
```

Open [health](http://127.0.0.1:8000/health), [Swagger UI](http://127.0.0.1:8000/docs), or [OpenAPI JSON](http://127.0.0.1:8000/openapi.json).

The copy command uses PowerShell. On macOS or Linux, use `cp .env.example .env`. Process environment variables take precedence over `.env`.

The example `.env` enables the static analyzer and SQLite in real mode. Put prepared bundles in `.chainproof/cases/<case_id>/bundle.json` and keep the unpacked snapshots within each case directory. The backend creates `.chainproof/reports.sqlite3` and its parent directory as needed. Keep the database path on durable local storage and reuse it after a restart. The integration contract describes the bundle format and adapter configuration.

For synthetic demonstrations, set `CHAINPROOF_SCAN_MODE=fixture` in `.env` and restart. POST `{"case_id":"hook"}` to `/v1/scans`. Fixture reports set `synthetic: true` and history is held in memory per process.

Set `CHAINPROOF_CORS_ORIGINS` to a JSON array of exact frontend origins, such as `["http://localhost:3000"]`. The default allows no cross-origin requests. Set `CHAINPROOF_ANALYSIS_TIMEOUT_SECONDS` to change the per-dependency analyzer deadline, which defaults to 10 seconds. Structured scan logs on stderr include the scan ID, stage, duration, and outcome.

## CLI and artifacts

```sh
uv run --locked python -m chainproof scan --bundle cases/hook --out out
```

The checked-in bundle explicitly selects a synthetic case. Use `cases/clean`, `cases/review`, or `cases/hook`. For real analysis, retain the real-mode settings and pass `--bundle .chainproof/cases/<case_id>`. Each completed scan writes `report.json`, `report.sarif`, and `comment.md`, including BLOCK scans. A completed real CLI scan is visible in API history when both processes use the same database.

| Exit code | Meaning |
| --- | --- |
| 0 | ALLOW or WARN |
| 1 | BLOCK |
| 2 | Technical failure |

WARN requires human review. Exit code 0 alone cannot enforce approval. Inspect the JSON report's `decision` in CI before advancing a WARN scan.

## Verification and contract generation

```sh
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked chainproof generate-contracts
```

Commit regenerated contract files with changes to their source models or routes. The tests check generated schemas and OpenAPI for drift.

`uv run --locked pytest tests/test_real_integration.py` exercises the actual analyzer and SQLite using locally generated inert npm and PyPI snapshots. It covers reachability, evidence, durable retrieval, exports, and failure handling.

- [API contract and synthetic examples](docs/API_CONTRACT.md)
- [Analyzer and store interfaces and team handoff](docs/INTEGRATION_CONTRACT.md)
