# Cloud architecture and release gates

| Component | Current boundary |
| --- | --- |
| Vercel dashboard | Protected static preview with the canonical benchmark. Scan controls require a configured API. |
| FastAPI | The cloud entry point validates Supabase access tokens on every scan and report request. The existing loopback/Docker entry point remains available. |
| Analyzer | The cloud adapter boots a pinned Sandbox snapshot with deny-all networking and no ports. It transfers bounded files and reuses the existing registry analyzer. The local configuration still selects Docker. |
| Data | The PostgreSQL adapter scopes operations to the verified owner using transaction-local settings and RLS. SQLite remains the local report store. |

For a cloud implementation, use Vercel's Python FastAPI runtime for bounded requests and a PostgreSQL connection pooler. Treat the function filesystem as temporary. Acquire from approved registries with the existing digest and extraction checks, then send only verified snapshots and scoped metadata to a non-persistent Sandbox. Keep the control-plane token and database credentials in the API. Run a trusted, locked analyzer build as a non-root worker with explicit CPU, memory, process and output bounds. Require deny-all egress, success/failure/timeout cleanup and no public port before registry mode is enabled. Preserve policy computation and report persistence on the API side. [FastAPI runtime](https://vercel.com/docs/frameworks/backend/fastapi) · [Sandbox firewall](https://vercel.com/docs/sandbox/concepts/firewall)

Require Auth verification at the API, per-owner report checks for list, detail and all downloads, and defense-in-depth RLS with cross-user denial verified using real users. Bind quota checks to the verified user and make them atomic across instances. Set a narrow CORS allowlist, body and duration limits, and a scheduled retention policy. Supabase Free includes 500 MB database storage and up to two active Free projects, with inactivity pausing. Confirm capacity in the actual organization before provisioning. [Supabase pricing](https://supabase.com/pricing)

## Migration review

The [proposed migration](../deploy/supabase/001_chainproof.sql) creates a private schema, a non-login RLS role, an owned JSONB report table referencing Auth users, and an atomic lease table. It does not change existing tables or migrate a local SQLite database. The database login must be provisioned separately with permission to set `chainproof_writer`. Never use the browser key or the database administrator account as the application database credential.

The quota admits up to 24 submissions globally per rolling day, up to four per owner, one per owner per minute, and two concurrent scans globally. Failed attempts still consume their reservation. Each lease expires after three minutes. Admission removes reports older than 30 days and rejects payloads larger than 256 KiB on persistence. The application hides expired reports even between cleanup runs. Quotas are an application budget in addition to the account's Hobby and Free usage limits.

The hosted app accepts only an HTTPS API origin or the explicit same-origin frontend mode. The public Supabase project URL and publishable key are suitable for the browser. The PostgreSQL DSN and Vercel credentials stay on the API side and never enter the worker. Use named preview test users with registration disabled before enabling live tests.

## Private Docker fallback

Use a teammate-controlled Docker host and bind Uvicorn to loopback. A no-cost option for an eligible personal demo is Tailscale Serve over HTTPS on an authenticated private tailnet with narrowly scoped grants. Use a dedicated audit SQLite file. A shared demo database is visible to authorized demo participants, so keep it free of private reports. The host must stay online. Verify private DNS, HTTPS, CORS and browser access from a second authorized device, plus denial from outside the tailnet. A public tunnel should only be considered after application-level authentication and report ownership are in place. [Tailscale Serve](https://tailscale.com/kb/1312/serve) · [Tailscale Free plan](https://tailscale.com/kb/1154/free-plans-discounts)
