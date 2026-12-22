# ChainProof backend release verification

The tested backend runtime is `26f6ff7172cd62ae27044398ef3bed8188b0f8be`. The release handoff is a documentation-only commit on `backend`. Its exact SHA is available in the history of this report. [Release commit history](https://github.com/jeevan-9797/Token-Burners-/commits/backend/docs/BACKEND_FINAL_REPORT.md)

## Architecture and scope

FastAPI and the CLI feed npm lockfile v3 or pinned PyPI requirements deltas into a shared scan service. Jyotir’s static analyzer compares behavior, traces reachability, reports provenance, and supplies risk factors and evidence. The backend computes the score and policy overrides. A deterministic template explains the validated result. SQLite stores complete reports, and the API and CLI expose JSON, SARIF, and Markdown.

Prepared cases use the static analyzer on trusted local snapshots. Registry scans acquire exact public artifacts over HTTPS, verify published digests and applicable lockfile digests, extract within a temporary workspace, and run the analyzer in Docker. Fixture mode serves synthetic demonstrations. [API contract](API_CONTRACT.md) · [Integration contract](INTEGRATION_CONTRACT.md) · [Startup and demo commands](DEMO_RUNBOOK.md)

## Repository audit

| Area | Verified revision |
| --- | --- |
| Backend runtime | `26f6ff7172cd62ae27044398ef3bed8188b0f8be` |
| Jyotir’s analyzer | `4a46203153a8202762caf88221712e77ae1d2e93`, integrated |
| Kushmitha’s SQLite implementation | `63b3aae07f6d0b306af9eb944df998b8b0c5dd64`, integrated. Branch tip `c18dec01275f481494e93f9b77b342da0c5834cc` is pitch work. |
| Hemachandra’s dashboard | `450937aa630b14aadbc357f75aac84cc86379fe2`, tested from an isolated checkout |
| Docker verification workflow | Backend workflow introduced at `28e4a98d1ec15d18e4178c6c27f2720e033d781c` |
| Dependency PR scanning workflow | No Tabitha implementation commit found in the fetched remote refs or repository PR search |

## Docker CI evidence

GitHub Actions run `51058813560` checked out the exact backend runtime SHA above. The job logged 261 passing tests in 3.85 seconds, successful Ruff checks, and a successful worker image build. Ubuntu 24.04.5 LTS ran Docker Engine 28.0.4. The artifact's `isolation.json` records a successful real-container check and timeout cleanup. The probe checks network isolation, non-root identity, read-only filesystem and mounts, writable tmpfs, capabilities, and cgroup limits. The same job validated a real static analysis response and compared both public updates through the API and CLI. [CI run](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51058813560) · [Verification artifact](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51058813560/artifacts/17545643969)

| Actual comparison | Decision | Coverage | API time | CLI time |
| --- | --- | --- | ---: | ---: |
| npm `is-number` 6.0.0 → 7.0.0 | 0 ALLOW | Complete | 1,036.94 ms | 1,146.82 ms |
| PyPI `six` 1.16.0 → 1.17.0 | 0 WARN | Partial provenance coverage | 779.06 ms | 954.59 ms |

All four artifacts passed published-digest verification. The `six` WARN is the partial-coverage policy floor because maintainer and repository records were unavailable. The artifact includes digests, evidence, scan IDs, stage timings, and all three export formats for both API and CLI scans.

## Local verification

- Python 3.11.18 ran all 261 backend tests in 37.14 seconds. Ruff lint and format checks passed. The regression suite includes mocked registry transport and worker tests. The real Docker evidence is the CI run above.
- One real-mode Uvicorn server returned HTTP 201 for all four prepared cases. It accepted the exact configured browser origin, withheld the access-control header for another origin, and returned `503 DOCKER_UNAVAILABLE` for a local registry request. A new Uvicorn process recovered the saved results and exports from the same SQLite file.
- Actual CLI runs returned 0 for ALLOW and WARN, 1 for BLOCK, and 2 for an invalid bundle. All completed cases wrote JSON, SARIF, and Markdown, including BLOCK.
- The frontend at `450937a` passed 25 Vitest tests and its TypeScript/Vite build. Playwright with Edge exercised the actual frontend and Uvicorn at desktop and 390 px mobile widths. It verified all demo cases, the correction button, verdicts, evidence, explanations, links, downloads, shared history, service-error handling, and literal text rendering of an HTML-like evidence string.
- The browser rendered both archived CI reports from local SQLite and showed the live-registry label and partial coverage. No artifact integrity indicator was present in the dashboard. A new registry form submission correctly showed the local Docker-unavailable error. Live API/CLI comparisons and browser rendering were verified in those separate environments.

| Prepared case | Verdict | Coverage | Reachability and evidence |
| --- | --- | --- | --- |
| `clean` | 0 ALLOW | Complete | None, no new evidence |
| `review` | 51 WARN | Complete | Call, reachable network evidence |
| `hook` | 70 BLOCK | Complete | Install hook and repository change |
| `hook_fixed` | 0 ALLOW | Complete | 1.0.1 → 1.0.2, install hook removed, comparable provenance |

See [release readiness and security limits](RELEASE_READINESS.md) and the [teammate handoff](TEAM_HANDOFF.md).
