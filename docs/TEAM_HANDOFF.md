# ChainProof team handoff

## Jeevan — backend

Use `backend` for the combined local demo and retain one SQLite path across restarts. Keep the verified runtime pinned to `26f6ff7172cd62ae27044398ef3bed8188b0f8be` when interpreting the Docker evidence. If runtime code changes, run Docker verification against the new SHA. [Startup and demo](DEMO_RUNBOOK.md) · [Final audit](BACKEND_FINAL_REPORT.md)

## Jyotir — analyzer and isolation

The integrated analyzer commit is `4a46203153a8202762caf88221712e77ae1d2e93`. Retain the successful run and artifact as evidence. On subsequent runtime changes, push the new test SHA to a fresh `codex/registry-isolation-verify-*` branch and record the job and artifact. Recheck the real worker and both registry comparisons. [Docker verification commands](ANALYZER_ISOLATION.md) · [Verified CI run](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51058813560)

## Hemachandra — frontend

The tested frontend is `450937aa630b14aadbc357f75aac84cc86379fe2`. Point `VITE_API_BASE_URL` to the backend and set `CHAINPROOF_CORS_ORIGINS` to the frontend’s exact origin. Use `POST /v1/scans` for the demo selector and correction button, and `POST /v1/registry-scans` for the exact-version form.

Render each registry dependency’s `artifacts[]` with version, verified integrity, verification sources and SHA-256. Keep those signals separate from publisher trust. Add a browser regression using a registry report with partial provenance coverage. Verify a fresh browser-submitted registry comparison on a Docker-enabled combined server. The current UI uses familiar case IDs to identify prepared demos, so an operator override of a demo ID can inherit the demo label. [API contract](API_CONTRACT.md)

## Tabitha — integration and dependency PR workflow

Share the dependency PR scanning workflow branch or PR when available. The existing **Verify registry isolation** workflow validates the Docker worker and exact public comparisons, while the dependency PR gate needs its own workflow and results.

- On a Docker-capable runner, use a trusted ChainProof revision and the verified worker image. Treat candidate base/head manifests as data. Keep candidate dependency installs, lifecycle scripts and candidate workflow code out of the analyzer job.
- Run `uv run --locked chainproof scan --base BASE --head HEAD --ecosystem npm --out out/scan` with configured SQLite and registry mode. Validate ALLOW exit 0, WARN exit 0 with an explicit review gate from `report.json`, BLOCK exit 1, and technical failure exit 2.
- Upload JSON, SARIF and Markdown for completed BLOCK scans even when the gate fails. Preserve the JSON policy decision as the source for workflow branching.
- Re-run the browser checklist against a Docker-enabled server after the integrity indicator is added. Retain the tested frontend SHA, backend SHA, workflow URL, artifacts and observed results. [Demo runbook](DEMO_RUNBOOK.md)

## Kushmitha — database

SQLite at `63b3aae07f6d0b306af9eb944df998b8b0c5dd64` is integrated. Keep the same file across restarts and preserve complete report JSON, atomic inserts and duplicate-ID rejection. Use a dedicated persistent location for a controlled deployment and verify that registry integrity records and explanations survive retrieval.
