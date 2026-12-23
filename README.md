# ChainProof

**Would you approve a patch that adds an install step?**

ChainProof, from Team Token Burners, is a dependency review tool for **npm** and **PyPI**. It compares the old and new versions of a dependency without running either one, then returns an `ALLOW`, `WARN` or `BLOCK` decision based on newly introduced capabilities, provenance and reachability.

## Why ChainProof?

Traditional advisory scanners match known CVEs. ChainProof looks for behavioral changes introduced in routine version bumps:

- **Zero-execution static diffing**: Parses JavaScript (`tree-sitter`), Python (`ast`), `package.json` lifecycle hooks and package metadata as inert text.
- **One-hop reachability**: Distinguishes install-time triggers, direct consumer call paths, import-only exposure and code with no traced path.
- **Deterministic policy**: Reports include the factor breakdown, reason codes, evidence locations and a recommended action. Explanations come from a fixed template and cannot alter a verdict.
- **One contract**: The CLI, FastAPI service, SQLite report store and React dashboard share the same scan engine and report schema.

## Risk scoring and policy

Each updated package is scored on five factors (`0–100`), rounded half up to an integer:

```text
Score = round((35C + 25P + 20R + 10O + 10E) / 100)
```

| Factor | Weight | What it measures |
| :--- | :---: | :--- |
| **C: Capability** | 35% | New or changed install hooks, process launch, credential-path reads (`100`); new network or environment access (`60`); other new file writes (`30`) |
| **P: Provenance** | 25% | Maintainer change (`60`); changed repository (`20`); no detected change (`0`) |
| **R: Reachability** | 20% | Install trigger or traced app call (`100`); import-only (`50`); no path or unknown (`0`) |
| **O: Obfuscation** | 10% | Encoded payload with dynamic evaluation (`100`); encoded literal alone (`30`) |
| **E: Exposure** | 10% | Not known to be development-only (`100`); development-only or no risk signal (`0`) |

| Decision | When |
| :--- | :--- |
| `BLOCK` | Score 70–100 |
| `WARN` | Score 40–69, or a lower score with a new or changed install hook, a credential-path read, new network and environment access together, or partial coverage |
| `ALLOW` | Score below 40 with none of the conditions above |

A technical failure returns an error and no decision, so it never appears as `ALLOW`.

## Demo cases

The four cases use inert local snapshots and need no Docker or network access after setup.

| Case | Ecosystem | What changed | Factors `(C, P, R, O, E)` | Score | Decision | CLI exit |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| `clean` | npm | Documentation change only | `(0, 0, 0, 0, 0)` | 0 | `ALLOW` | 0 |
| `review` | PyPI | New network call traced from the app | `(60, 0, 100, 0, 100)` | 51 | `WARN` | 0 |
| `hook` | npm | New `install` hook (`package.json:5`) and repository change (`metadata.json:3`) | `(100, 20, 100, 0, 100)` | 70 | `BLOCK` | 1 |
| `hook_fixed` | npm | Install hook removed, 1.0.1 → 1.0.2 | `(0, 0, 0, 0, 0)` | 0 | `ALLOW` | 0 |

Each case compares `demo-lib` 1.0.0 → 1.0.1, except `hook_fixed`, which compares the flagged 1.0.1 with the corrected 1.0.2. Both of those versions list the same repository, so no provenance change is reported and the score is 0. Comparing the original 1.0.0 with 1.0.2 instead would score 15 `ALLOW`, because the repository changed between those versions.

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

## Reviewer dashboard

The dashboard uses Node 22.22.2 or later in the Node 22 release line. With the backend running, open a second terminal at the repository root.

```sh
cd web
npm ci --ignore-scripts --no-audit --no-fund
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). Use `localhost`, not `127.0.0.1`, because the backend's example CORS setting matches the exact address. The dashboard calls `http://localhost:8000` by default. To use another backend, copy `web/.env.example` to `web/.env` and change `VITE_API_BASE_URL`. [Dashboard guide](web/README.md)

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

Run the dashboard checks from `web/`.

```sh
npm test
npm run lint
npm run build
```

Run `uv run --locked python scripts/benchmark_risk_model.py` to reproduce the labelled synthetic benchmark. [Results and scope](docs/RISK_MODEL_VALIDATION.md) · [OWASP and NIST mappings](docs/SECURITY_STANDARDS_MAPPING.md)

## Release verification

- The browser suite runs the built dashboard against FastAPI. It verifies all four demo decisions, evidence, exports, and history after a backend restart. Run `npm exec -- playwright install chromium` and `npm run test:e2e` from `web/` after the build, with ports 3000 and 8000 free.
- The release workflow runs the browser suite with Docker and live npm, PyPI, and OSV comparisons. On a host with the worker image built, set `CHAINPROOF_BROWSER_LIVE=true` before running the suite.
- Same-repository pull requests run backend and frontend tests and scan modified existing npm v3 `package-lock.json` and PyPI `requirements.txt` pairs. All changed dependency files are listed for review. New, removed, and other manifest formats require manual review. The check requires a reviewer to address WARN and fails on BLOCK or technical errors. Configure the **Result** status as required to enforce the gate.

## Repository structure

```text
chainproof/
├── analyzer/     # Static JS/Python parsers, diffing, reachability, explanations
├── registry/     # Registry downloads, verification and Docker isolation
├── services/     # Scan pipeline, SQLite report store, packaged demo cases
├── schemas/      # Report and request models
├── exports/      # JSON, SARIF 2.1.0 and Markdown exporters
├── main.py       # FastAPI application entry point
├── api.py        # API routes
├── cli.py        # Command line
├── delta.py      # Lockfile and pinned requirements diffing
└── policy.py     # Scoring and decision rules
contracts/        # JSON Schemas, OpenAPI document and example reports
cases/            # CLI demo bundles
docs/             # Contracts, runbooks and release reports
scripts/          # Docker isolation verification
tests/            # Backend tests
web/              # React, TypeScript and Vite dashboard
```

## Security model and limitations

- **No package execution**: Scanned packages are treated as read-only data. ChainProof does not install, import or execute their code.
- **Pull-request trust boundary**: Fork pull requests have a read-only dependency file listing. Tests and scans run after a maintainer reviews the change and transfers it to a same-repository branch. CI never installs the candidate dependency as part of the scanner. Workflow test installation uses the repository's own locked dependencies.
- **Local use only**: The API has no authentication. Keep it on a trusted or loopback network. [Release readiness](docs/RELEASE_READINESS.md)
- **Honest scope**: Risk scores rank human review priority and do not estimate the probability of malware. Static reachability identifies a *possible* trigger path. The absence of a traced path does not prove safety, and the demo cases do not establish general detection accuracy.

## Documentation

- [API contract and synthetic examples](docs/API_CONTRACT.md)
- [Analyzer and store interfaces and team handoff](docs/INTEGRATION_CONTRACT.md)
- [Registry acquisition and limits](docs/REGISTRY_ACQUISITION.md)
- [Analyzer isolation and Docker setup](docs/ANALYZER_ISOLATION.md)
- [Offline and registry demonstration runbook](docs/DEMO_RUNBOOK.md)
- [Backend final report](docs/BACKEND_FINAL_REPORT.md)
- [Release readiness and security limits](docs/RELEASE_READINESS.md)
- [Team handoff](docs/TEAM_HANDOFF.md)
- [Risk model validation](docs/RISK_MODEL_VALIDATION.md)
- [OWASP and NIST mappings](docs/SECURITY_STANDARDS_MAPPING.md)
- [Known vulnerability and CVSS contract](docs/CVSS_INTEGRATION.md)
