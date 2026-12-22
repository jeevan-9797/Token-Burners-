# ChainProof demo runbook

## One server for the frontend

From the repository root, copy `.env.example` to `.env` if needed. Use these settings and set the CORS origin to the address where the frontend runs.

```dotenv
CHAINPROOF_SCAN_MODE=real
CHAINPROOF_ANALYZER=static
CHAINPROOF_REPORT_STORE=sqlite
CHAINPROOF_REPORT_DB_PATH=.chainproof/reports.sqlite3
CHAINPROOF_DEMO_CASES_ENABLED=true
CHAINPROOF_REGISTRY_ENABLED=true
CHAINPROOF_CORS_ORIGINS=["http://localhost:3000"]
```

```sh
uv sync --locked --python 3.11
uv run --locked uvicorn chainproof.main:app --host 127.0.0.1 --port 8000
```

Send each case ID to `POST http://127.0.0.1:8000/v1/scans` as JSON, for example `{"case_id":"hook_fixed"}`.

| Case ID | Score and decision |
| --- | --- |
| `clean` | 0 ALLOW |
| `review` | 51 WARN |
| `hook` | 70 BLOCK |
| `hook_fixed` | 0 ALLOW |

The real static analyzer runs on the packaged snapshots. `hook_fixed` compares 1.0.1 to corrected 1.0.2. Set the frontend registry form to `POST /v1/registry-scans` on the same base URL. Completed scans from both routes appear in `GET /v1/scans` and survive restart. The packaged demos work without a Docker worker. Registry scans require one and return `503 DOCKER_UNAVAILABLE` when it is unavailable.

For the dashboard, use the frontend revision `450937aa630b14aadbc357f75aac84cc86379fe2` in a separate checkout. In its `web/` directory, set `VITE_API_BASE_URL=http://127.0.0.1:8000` in `.env`, then run `npm ci` and `npm run dev`. Open `http://localhost:3000` with the CORS origin above. The report for `hook` includes a button to scan the corrected `hook_fixed` release.

For custom local cases, put bundles under `CHAINPROOF_CASE_DIR`. Local descriptors take precedence over matching packaged IDs, and descriptor errors are returned to the caller.

## Offline demonstration

From the repository root, install the locked environment. No Docker engine or network access is needed to scan these cases after setup.

```sh
uv sync --locked --python 3.11
uv run --locked python -m chainproof scan --bundle cases/clean --out out/clean
uv run --locked python -m chainproof scan --bundle cases/review --out out/review
uv run --locked python -m chainproof scan --bundle cases/hook --out out/hook
uv run --locked python -m chainproof scan --bundle cases/hook_fixed --out out/hook_fixed
```

The four CLI cases have the scores above. Each completed scan creates JSON, SARIF, and Markdown. BLOCK exits 1 after the files are written. WARN exits 0 and still requires human review. For the fixture API, set `CHAINPROOF_SCAN_MODE=fixture` and POST a case ID to `/v1/scans`. The fixture API uses synthetic labeling and in-memory history.

## Public registry demonstration

Build the [analyzer image](ANALYZER_ISOLATION.md), use the real-mode example configuration with SQLite, and set `CHAINPROOF_REGISTRY_ENABLED=true`. Start the backend.

```sh
uv run --locked uvicorn chainproof.main:app --host 127.0.0.1 --port 8000
```

Send these bodies to `POST /v1/registry-scans` as JSON. Use returned scan IDs to retrieve the saved reports and downloads.

```json
{"ecosystem":"npm","package":"is-number","old":"6.0.0","new":"7.0.0"}
```

```json
{"ecosystem":"pypi","package":"six","old":"1.16.0","new":"1.17.0"}
```

The comparison endpoint accepts package identity and exact versions, with `old: null` for an addition. For a batch using a local npm v3 lockfile or exact-pin Python requirements file, use the CLI.

```sh
uv run --locked chainproof scan --base base/package-lock.json --head head/package-lock.json --ecosystem npm --out out/registry
```

Optionally add `--app path/to/consumer` to supply consumer source for reachability. The HTTP endpoint has no consumer path input. Inspect the observed coverage, risk score, reason codes, and artifact integrity records. Use JSON stage logs to record acquisition and analysis durations. Treat HTTP 503 `DOCKER_UNAVAILABLE` or CLI exit 2 as an environment blocker. Registry connectivity and artifact verification alone leave the live risk result unmeasured.

On a laptop without Docker, run the prepared demo and use the verified CI artifact for the live portion. Run `51058813560` observed **0 ALLOW** with complete coverage for `is-number` and **0 WARN** with partial provenance coverage for `six`. The downloaded artifact includes both sets of reports. [Docker CI run and artifact](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51058813560) · [Release verification details](BACKEND_FINAL_REPORT.md)
