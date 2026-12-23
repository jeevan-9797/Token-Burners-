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
