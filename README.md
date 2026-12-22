# Token-Burners-

# ChainProof

**Would you approve a patch that adds an install step?**

ChainProof is a pre-merge dependency review gate for **npm** and **PyPI**. Instead of waiting for a CVE after a malicious release lands in production, ChainProof statically diffs old and new dependency snapshots *before* installation—surfacing newly introduced capabilities, provenance shifts, consumer reachability, and an auditable `ALLOW` / `WARN` / `BLOCK` verdict.

---

## Why ChainProof

Traditional advisory scanners match known CVEs. ChainProof catches behavioral changes introduced in routine version bumps:

- **Zero-execution static diffing**: Parses JavaScript (`tree-sitter`), Python (`ast`), `package.json` lifecycle hooks, and package metadata as inert text—ignoring whitespace and line shifts.
- **One-hop reachability**: Distinguishes install-time triggers (`postinstall`), direct consumer call paths, import-only exposure, and unreachable code.
- **Deterministic policy over black-box scores**: Every decision maps to explicit evidence (`file:line`), bounded factor breakdowns, and actionable remediation. Optional AI narration rewrites verified evidence only and can never alter a verdict.
- **One contract everywhere**: The local CLI, FastAPI service, SQLite report store, React reviewer dashboard, and GitHub Actions workflow all share the same scan engine and JSON schema.

---

## Risk Scoring & Policy

Each updated package is scored once on five bounded factors (`0–100`) and rounded half up to an integer:

```text
Score = round((35C + 25P + 20R + 10O + 10E) / 100)
```

| Factor | Weight | What It Measures |
| :--- | :---: | :--- |
| **C — Capability** | 35% | New/changed install hooks, process launch, credential-path reads (`100`); new network or env access (`60`); other new file writes (`30`) |
| **P — Provenance** | 25% | Confirmed maintainer change (`60`); changed repository (`20`); verified unchanged (`0`) |
| **R — Reachability** | 20% | Install trigger or traced app call (`100`); import-only (`50`); no path or unknown (`0`) |
| **O — Obfuscation** | 10% | Encoded payload + dynamic evaluation (`100`); encoded literal alone (`30`) |
| **E — Exposure** | 10% | Production or CI exposure (`100`); development-only (`0`) |

**Policy rules (applied in order):**

- **`BLOCK` (70–100)**: Fails the CI scan check (exit code `1`).
- **`WARN` (40–69, or mandatory triggers)**: Required for any new/changed install hook, credential-path read, combined new network + env access, or `partial` coverage from unknown/unparseable inputs (exit code `0`).
- **`ALLOW` (<40, complete coverage)**: Clean or low-signal updates (exit code `0`).
- **Fail-closed**: Worker failures, parser timeouts, or missing reports exit `2` (HTTP `503`) and never appear as `ALLOW`.

---

## Bundled Reproducible Cases

All demo cases run completely offline using inert local snapshots:

| Case | Ecosystem | What Changed | Factors `(C, P, R, O, E)` | Score | Decision | CLI Exit |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| `clean` | npm | Documentation change only | `(0, 0, 0, 0, 0)` | `0` | `ALLOW` | `0` |
| `review` | PyPI | New network call traced from app in production | `(60, 0, 100, 0, 100)` | `51` | `WARN` | `0` |
| `hook` | npm | New `postinstall` hook (`package.json:5`) + repo change (`metadata.json:3`) | `(100, 20, 100, 0, 100)` | `70` | `BLOCK` | `1` |

---

## Quick Start

### 1. Local CLI (Offline)

Scan a local bundle and export `report.json`, `report.sarif` (SARIF 2.1.0), and `comment.md`:

```bash
python -m chainproof scan --bundle cases/hook --out out
```

### 2. Backend API (FastAPI + SQLite)

Start the local API server (Python 3.11+):

```bash
uvicorn chainproof.api:app --reload
```

Core endpoints:

- `GET /health` — liveness check (`{"ok": true}`)
- `POST /v1/scans` — run a bundled case (`{"case_id": "hook" | "review" | "clean"}`)
- `GET /v1/scans` — list persisted scans, newest first
- `GET /v1/scans/{id}` — retrieve a saved scan report
- `GET /v1/scans/{id}/report.json` | `report.sarif` | `comment.md` — download scan exports

### 3. Reviewer Dashboard (`web/`)

Set `VITE_API_BASE_URL` to your local FastAPI URL and launch the React + TypeScript + Vite dashboard:

```bash
cd web
npm install
npm run dev
```

---

## Repository Structure

```text
chainproof/
├── analyzer/     # Static JS/Python parsers, stable diffing, reachability, explanations
├── store/        # SQLite report store and idempotent migrations
├── api.py        # FastAPI endpoints (strict schema validation, no stack traces)
├── cli.py        # Local CLI sharing the same scan pipeline
├── delta.py      # Lockfile and pinned requirements diffing
├── policy.py     # Single-source-of-truth scoring and decision engine
└── exports/      # JSON, SARIF 2.1.0, and escaped Markdown comment exporters
contracts/        # Frozen JSON Schemas, OpenAPI spec, and shared fixtures
cases/            # Inert offline demo bundles (clean, hook, review)
web/              # React + TypeScript + Vite reviewer dashboard
tests/            # Contract, analyzer, policy, persistence, and integration tests
```

---

## Security Model, Permissions & Limitations

- **No package execution**: Candidate dependencies and PR files are strictly treated as read-only data. ChainProof never installs, imports, decodes, or executes scanned package code.
- **Least-privilege CI**: The GitHub Actions workflow runs read-only on `pull_request`, uploads artifacts even on `BLOCK`, and generates an offline `comment.md` preview by default. Preventing a merge requires configuring the scan check as a required status check in repository settings.
- **Honest scope**: Risk scores rank human review priority and do not estimate the probability of malware. Static reachability identifies a *possible* trigger path; the absence of a traced path does not prove safety, and three local fixtures do not establish general detection accuracy.
