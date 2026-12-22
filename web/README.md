# ChainProof dashboard

React, TypeScript and Vite. It shows the backend's verdict and never calculates its own.

## Run

Needs Node 22.12 or newer. Start the backend first, from a checkout of the `backend` branch (PowerShell):

```powershell
uv sync --locked --python 3.11
$env:CHAINPROOF_SCAN_MODE="fixture"
$env:CHAINPROOF_CORS_ORIGINS='["http://localhost:3000"]'
uv run --locked uvicorn chainproof.main:app --host 127.0.0.1 --port 8000
```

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

## Stable labels for tests

- Buttons: `Run scan`, `Compare versions`, `Scan the corrected version`, `Retry`, `Cancel`, `Try a demo case`, `Back to scan options`
- Evidence buttons: `Why it matters: <file>:<line>`
- Links: `New scan`, `History`, `JSON`, `SARIF`, `PR comment`
- Fields: `Ecosystem`, `Package name`, `Old version`, `New version`
- Errors use `role="alert"`. Loading uses `role="status"`.

## Known limits

- Fixture mode serves the demo cases but not registry scans. Real mode serves registry scans but not the packaged demo cases.
- The API has no path field. The chain comes from `lifecycle_hook` or the text after `via` in `Evidence.message`.
- "Why it matters" text is fixed per finding type in `src/lib/presentation.ts`.
