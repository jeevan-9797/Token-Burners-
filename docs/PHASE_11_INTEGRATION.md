# Phase 11 integration

- **Hemachandra** can submit a raw ZIP with query parameters or a JSON GitHub request as described
  in [the API contract](APPLICATION_AWARE_API.md). Render all four reachability states. Keep no
  detected path and unknown visually distinct.
- **Jyotir** owns analyzer integration against the [worker contract](APPLICATION_ANALYZER_CONTRACT.md).
  Use the existing Docker entrypoint and provision a matching Vercel Sandbox snapshot for the
  integration environment.
- **Tabitha** should validate both ecosystems and worker runtimes, malformed inputs, quota
  enforcement, report ownership, and existing exports in the combined integration branch.
- **Kushmitha** should verify backward-compatible report JSON round trips through SQLite and
  PostgreSQL RLS. The existing report JSON column can store the optional Phase 11 fields without a
  database schema change. Do not store or expose uploaded source.

The integration branch requires review before production deployment.

## Local verification

```sh
uv sync --locked --extra cloud
docker build -f Dockerfile.analyzer -t chainproof-analyzer:local .
uv run --locked python scripts/verify_registry_isolation.py --out out/phase-11
uv run --locked --extra cloud pytest
```

To start the local API, use the repository's SQLite settings with
`CHAINPROOF_SCAN_MODE=real` and `CHAINPROOF_REGISTRY_ENABLED=true`, then run
`uv run --locked uvicorn chainproof.main:app --host 127.0.0.1 --port 8000`.
For cloud integration, build a fresh Sandbox snapshot from the reviewed feature commit and configure
its ID in the integration environment. Old workers can still handle package-only scans.
With that snapshot ID in `CHAINPROOF_CLOUD_SANDBOX_SNAPSHOT_ID` and Vercel credentials scoped to
the integration project, run
`uv run --locked --extra cloud python scripts/verify_cloud_sandbox.py --application`.
