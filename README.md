# ChainProof

ChainProof is a software supply-chain security platform from Team Token Burners. It is designed to compare npm and PyPI dependency versions and return an ALLOW, WARN, or BLOCK decision based on newly introduced capabilities, provenance, and reachability.

The FastAPI service and CLI compare dependency manifests, analyze npm and PyPI source snapshots, apply risk policy, and save completed reports in SQLite. Registry scans acquire official artifacts, verify their digests, and run the analyzer in Docker.

## Setup and startup

Install [uv](https://docs.astral.sh/uv/getting-started/installation/) and run these commands from the repository root.

```powershell
uv python install 3.11
uv sync --locked --python 3.11
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
uv run --locked uvicorn chainproof.main:app --host 127.0.0.1 --port 8000
```

Open [health](http://127.0.0.1:8000/health), [Swagger UI](http://127.0.0.1:8000/docs), or [OpenAPI JSON](http://127.0.0.1:8000/openapi.json).

The copy command uses PowerShell. On macOS or Linux, use `cp .env.example .env`. Process environment variables take precedence over `.env`.

The example `.env` enables the static analyzer, SQLite, and the four packaged demonstrations in real mode. To enable both demo and registry routes on the same server, also set `CHAINPROOF_REGISTRY_ENABLED=true`. [Exact settings and requests](docs/DEMO_RUNBOOK.md)

Put custom prepared bundles in `.chainproof/cases/<case_id>/bundle.json` and keep the unpacked snapshots within each case directory. A local descriptor takes precedence over a packaged ID. The packaged catalog is disabled by default outside the example configuration. Both routes save completed reports in `.chainproof/reports.sqlite3`. Reuse the same database file after restarting to retain history.

For synthetic demonstrations, set `CHAINPROOF_SCAN_MODE=fixture` in `.env` and restart. POST `{"case_id":"hook"}` to `/v1/scans`. Fixture reports set `synthetic: true` and history is held in memory per process.

To enable registry scans, build the local worker with `docker build -f Dockerfile.analyzer -t chainproof-analyzer:local .`, set `CHAINPROOF_REGISTRY_ENABLED=true` in real mode, and use the configured SQLite path. Submit an exact comparison to `POST /v1/registry-scans`. With Docker or its image unavailable, the API returns `503 DOCKER_UNAVAILABLE`.

Set `CHAINPROOF_ADVISORY_LOOKUP_ENABLED=true` to include OSV known-vulnerability advisories and published CVSS vectors for registry target versions. The default is false. [Advisory contract](docs/CVSS_INTEGRATION.md)

Set `CHAINPROOF_CORS_ORIGINS` to a JSON array of exact frontend origins, such as `["http://localhost:3000"]`. The default allows no cross-origin requests. Set `CHAINPROOF_ANALYSIS_TIMEOUT_SECONDS` to change the per-dependency analyzer deadline, which defaults to 10 seconds. Structured scan logs on stderr include the scan ID, stage, duration, and outcome.

## CLI and artifacts

```sh
uv run --locked python -m chainproof scan --bundle cases/hook --out out
```

The checked-in bundle explicitly selects a synthetic case. Use `cases/clean`, `cases/review`, `cases/hook`, or `cases/hook_fixed`. For prepared source, pass `--bundle .chainproof/cases/<case_id>` with real-mode configuration. For registry acquisition, use two npm v3 lockfiles or two exact-pin PyPI requirements files.

```sh
uv run --locked chainproof scan --base base/package-lock.json --head head/package-lock.json --ecosystem npm --out out
```

Add `--app path/to/consumer` for optional consumer reachability input. Each completed scan writes `report.json`, `report.sarif`, and `comment.md`, including BLOCK scans. A completed real CLI scan is visible in API history when both processes use the same database.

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

Run `uv run --locked python scripts/benchmark_risk_model.py` to reproduce the labelled synthetic benchmark. [Results and scope](docs/RISK_MODEL_VALIDATION.md) · [OWASP and NIST mappings](docs/SECURITY_STANDARDS_MAPPING.md)

## Release verification

The controlled four-case demo passed in one backend instance and in the frontend browser test. The corrected case is `hook_fixed` at **0 ALLOW**, comparing `demo-lib` 1.0.1 → 1.0.2. GitHub Actions verified actual Docker isolation and both live registry comparisons on backend runtime commit `26f6ff7172cd62ae27044398ef3bed8188b0f8be`. Dashboard integrity rendering, the dependency-PR gate, and public deployment remain open. [Docker CI run](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51058813560)

- [API contract and synthetic examples](docs/API_CONTRACT.md)
- [Analyzer and store interfaces and team handoff](docs/INTEGRATION_CONTRACT.md)
- [Registry acquisition and limits](docs/REGISTRY_ACQUISITION.md)
- [Analyzer isolation and Docker setup](docs/ANALYZER_ISOLATION.md)
- [Offline and registry demonstration runbook](docs/DEMO_RUNBOOK.md)
- [Backend final report](docs/BACKEND_FINAL_REPORT.md)
- [Release readiness and security limits](docs/RELEASE_READINESS.md)
- [Team handoff](docs/TEAM_HANDOFF.md)
