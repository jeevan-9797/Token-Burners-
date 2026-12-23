# Cloud architecture and release gates

| Component | Current boundary |
| --- | --- |
| Vercel dashboard | Protected static preview with the canonical benchmark. Scan controls require a configured API. |
| FastAPI | The tested loopback/Docker service remains available for private use. Hosted FastAPI, PostgreSQL, and application-level authentication are pending. |
| Analyzer | `IsolatedAnalyzer` defines the readiness and analysis contract. Local acquisition still selects Docker. A Sandbox probe does not qualify a registry worker for release. |
| Data | SQLite remains the local report store. A Supabase-compatible store needs authenticated user scoping, tested RLS, and atomic server-side quota and retention policies. |

For a cloud implementation, use Vercel's Python FastAPI runtime for bounded requests and a PostgreSQL connection pooler. Treat the function filesystem as temporary. Acquire from approved registries with the existing digest and extraction checks, then send only verified snapshots and scoped metadata to a non-persistent Sandbox. Keep the control-plane token and database credentials in the API. Run a trusted, locked analyzer build as a non-root worker with explicit CPU, memory, process and output bounds. Require deny-all egress, success/failure/timeout cleanup and no public port before registry mode is enabled. Preserve policy computation and report persistence on the API side. [FastAPI runtime](https://vercel.com/docs/frameworks/backend/fastapi) · [Sandbox firewall](https://vercel.com/docs/sandbox/concepts/firewall)

Require Auth verification at the API, per-owner report checks for list, detail and all downloads, and defense-in-depth RLS with cross-user denial verified using real users. Bind quota checks to the verified user and make them atomic across instances. Set a narrow CORS allowlist, body and duration limits, and a scheduled retention policy. Supabase Free includes 500 MB database storage and up to two active Free projects, with inactivity pausing. Confirm capacity in the actual organization before provisioning. [Supabase pricing](https://supabase.com/pricing)

## Private Docker fallback

Use a teammate-controlled Docker host and bind Uvicorn to loopback. A no-cost option for an eligible personal demo is Tailscale Serve over HTTPS on an authenticated private tailnet with narrowly scoped grants. Use a dedicated audit SQLite file. A shared demo database is visible to authorized demo participants, so keep it free of private reports. The host must stay online. Verify private DNS, HTTPS, CORS and browser access from a second authorized device, plus denial from outside the tailnet. A public tunnel should only be considered after application-level authentication and report ownership are in place. [Tailscale Serve](https://tailscale.com/kb/1312/serve) · [Tailscale Free plan](https://tailscale.com/kb/1154/free-plans-discounts)
