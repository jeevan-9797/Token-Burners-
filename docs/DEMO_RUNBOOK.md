# Phase 5 demo runbook

## Offline demonstration

From the repository root, install the locked environment. No Docker engine or network access is needed to scan these cases after setup.

```sh
uv sync --locked --python 3.11
uv run --locked python -m chainproof scan --bundle cases/clean --out out/clean
uv run --locked python -m chainproof scan --bundle cases/review --out out/review
uv run --locked python -m chainproof scan --bundle cases/hook --out out/hook
```

Expected results are `0 ALLOW`, `51 WARN`, and `70 BLOCK`. Each completed scan creates JSON, SARIF, and Markdown. BLOCK exits 1 after the files are written. WARN exits 0 and still requires human review. For the fixture API, set `CHAINPROOF_SCAN_MODE=fixture` and POST a case ID to `/v1/scans`.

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
