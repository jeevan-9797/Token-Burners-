# ChainProof final end-to-end audit

The audit started from `main` at `2261ec52dec176b33350a89086be9dc0ff265c20` and uses the review branch `release/e2e-final-audit`. It leaves `main` unchanged. [Draft review and checks](https://github.com/jeevan-9797/Token-Burners-/pull/1)

## What changed

- Fixed the extractor's overly narrow npm root requirement after the live scoped-package scan returned `UNSAFE_ARCHIVE`. A verified package-name root now works alongside the conventional npm root. Negative tests keep mixed roots and unsafe paths rejected.
- Clarified that cancelling the browser wait can still leave the backend scan running. A deterministic browser test holds the request before it reaches the API, verifies the status UI, and exercises cancellation.
- Added live comparisons through both HTTP and Chromium, evidence files, five-width layout checks, true report navigation, OpenAPI response validation, concurrent SQLite reads and writes, and controlled upstream failure tests.

## Verification scope

- All four prepared cases used the real analyzer and matched the documented scores. The browser opened report details and evidence, expanded an OWASP explanation, used the corrected scan action, and downloaded JSON, SARIF and Markdown. History and reports remained accurate after a server restart. The audit checked layout at 390, 768, 1024, 1440 and 1920 pixels.
- History, scores, mapping, evidence, and advisories come from the API and SQLite. Fixture mode is explicit and test doubles remain confined to tests. The benchmark page deliberately reads the canonical synthetic results, which pytest reproduces.
- The release workflow builds the Docker worker on Ubuntu and tests its restrictions and cleanup. The draft PR triggers the actual pull-request checks. The release workflow also exercises the dependency gate against a real temporary Git base and head with public updates. BLOCK and technical outcomes are covered by the local policy, CLI and gate tests.
- The repository uses Oxlint, not ESLint. The audit ran the locked project linter, Vitest, TypeScript and the production build. Python uses locked uv, pytest and Ruff.

## Evidence and remaining limits

The Actions artifact contains sanitized per-comparison observations, artifact digests, isolation probe output, and Chromium captures. See the exact commit and run recorded under the draft PR checks. Public deployment remains blocked pending authentication, report ownership, and an isolated production deployment with quotas and storage controls. The repository's `main` branch protection flag is false. Maintainers must configure the `Result` check to enforce the dependency gate.

[API coverage](API_COVERAGE_MATRIX.md) · [Live registry results](LIVE_REGISTRY_VERIFICATION.md) · [Security findings](SECURITY_AUDIT.md) · [Deployment readiness](DEPLOYMENT_READINESS.md)
