# ChainProof dashboard

React, TypeScript and Vite. It shows the backend's verdict and never calculates its own.

## Run

Needs Node 22.12 or newer. Start the backend first, from a checkout of the `backend` branch (PowerShell):

```powershell
uv sync --locked --python 3.11
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
uv run --locked uvicorn chainproof.main:app --host 127.0.0.1 --port 8000
```

Set `CHAINPROOF_REGISTRY_ENABLED=true` in `.env` for live scans.

Then, in this folder:

```powershell
npm install
npm run dev
```

Open http://localhost:3000. Use `localhost`, not `127.0.0.1`, because the backend's CORS setting matches the exact address.
To use another backend, copy `.env.example` to `.env` and change `VITE_API_BASE_URL`.

`npm test` runs the tests. `npm run build` checks types and builds.

## Routes

| Route | Screen |
| --- | --- |
| `/` | New scan |
| `/scans/:scanId` | Report |
| `/history` | History |
| `/benchmark` | Benchmark |

## Stable labels for tests

- Buttons: `Run scan`, `Compare versions`, `Scan the corrected version`, `Retry`, `Cancel`, `Try a demo case`, `Back to scan options`
- Standards buttons: `Details: <identifier>`
- Evidence buttons: `Why it matters: <file>:<line>`
- Links: `New scan`, `History`, `Benchmark`, `See details`, `JSON`, `SARIF`, `PR comment`
- Fields: `Ecosystem`, `Package name`, `Old version`, `New version`
- Errors use `role="alert"`. Loading uses `role="status"`.

## Known limits

- Live scans need Docker; the demo cases do not.
- The API has no path field. The chain comes from `lifecycle_hook` or the text after `via` in `Evidence.message`.
- "Why it matters" text is fixed per finding type in `src/lib/presentation.ts`.
- Benchmark numbers are a saved copy in `src/data/benchmark.json` from backend commit `b39f224`. The API does not serve them, so update the file if the benchmark changes.
- Known-vulnerability results need `CHAINPROOF_ADVISORY_LOOKUP_ENABLED=true` in the backend `.env`, plus Docker and internet access.

## Application scans

`/application` checks whether a dependency update reaches a user's own code. It follows
`docs/APPLICATION_AWARE_API.md` and needs a backend that includes `/v1/application-scans/*`.

- **ZIP:** the browser lists direct dependencies and sends only supported source files and manifests.
- **GitHub:** the browser resolves a branch or tag to one commit through `api.github.com` and reads
  its manifests from `raw.githubusercontent.com`. The scan server then downloads that commit itself.
- **Browser test:** start an application-aware backend on port 8000, then run
  `npx playwright test application` with `CHAINPROOF_APPLICATION_E2E=true`.
