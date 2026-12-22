# ChainProof release readiness

| Area | Verification on the candidate SHA |
| --- | --- |
| Backend, analyzer and database | Complete pytest suite, Ruff, Uvicorn and SQLite restart checks, benchmark reproducibility |
| Frontend | Locked npm install, Vitest, lint, TypeScript and production build |
| Combined application | Playwright against the built dashboard and real API, including four demos, downloads, evidence and history after restart |
| Live registry and isolation | Docker worker probes and live npm and PyPI comparisons. The browser suite also checks registry artifact integrity and live lodash advisories. |
| Pull-request integration | Read-only changed-file listing, trusted same-repository tests, registry scans for modified supported manifest pairs, and release smoke tests for ALLOW and WARN |
| Public deployment | Blocked pending authentication, report access control, operational isolation and resource controls |

[Docker evidence](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51058813560) · [Backend verification report](BACKEND_FINAL_REPORT.md)

## Security verification

- Registry acquisition uses the official host allowlist, HTTPS, approved public destinations, redirect checks, version validation, and download size and time limits. Digest mismatch and missing supported integrity metadata fail the registry request. A verified artifact digest and publisher trust have different meanings.
- Extraction tests cover traversal, unsafe members, collisions, malformed archives and resource bounds. Docker verification exercised read-only mounts, disabled networking, non-root execution, process and memory limits, bounded output, and timeout cleanup. Registry analysis fails closed when Docker is unavailable.
- HTTP tests verified exact-origin CORS and typed errors. The browser test rendered an HTML-like evidence value as plain text. Backend tests cover relative evidence paths and safe export serialization. A targeted scan of tracked config, backend source and contracts found no standard key or token patterns.
- CI installs locked frontend dependencies with lifecycle scripts disabled. The analyzer treats package artifacts and manifests as data. The pull-request workflow keeps read-only permissions and gives forks a changed-file listing. Only reviewed same-repository changes are eligible for executable checks.

## Public deployment gates

The demo API lacks authentication and tenant-scoped report access. CORS controls browser-origin access. History and report download endpoints share one store, so keep this setup on a trusted or loopback network. Prepared snapshots are trusted operator inputs and run in-process. Registry workers share the Docker host's kernel or VM, and the backend needs access to a local Docker engine. A production rollout needs an isolated worker host or service, reviewed image and dependency controls, request authentication, per-user report access, quotas and rate limiting, storage and retention controls, and operational monitoring.

Check the run for the exact release candidate SHA before merging. Live Docker testing runs on the Docker-enabled Ubuntu runner.
