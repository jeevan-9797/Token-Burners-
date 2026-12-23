# Deployment readiness

| Environment | Verdict | Operating scope |
| --- | --- | --- |
| Local hackathon demonstration | Ready after the audit checks pass | Keep the API on loopback, use trusted prepared snapshots and an isolated SQLite file. |
| Live registry demo | Ready on the verified Docker-enabled environment | Build a trusted local worker image. Enable real registry mode and optional OSV lookup. |
| Public multi-user service | Blocked | Requires authentication, report ownership, ingress limits, worker-host isolation, quotas, retention, backup and monitoring. |

Follow the [README setup](../README.md) and [demo runbook](DEMO_RUNBOOK.md). Bind the API to `127.0.0.1` and run the dashboard on the configured exact CORS origin. Use the Docker-enabled Actions workflow for live verification when local Docker is unavailable. Use a separate database for verification and reserve production report storage for authorized users.

Before public deployment, settle a threat model for the worker host and require the dependency **Result** check on `main`. The gate covers modified existing supported manifest pairs and requires manual review for other changes. [Branch protection and required checks](https://docs.github.com/en/pull-requests/reference/status-checks)
