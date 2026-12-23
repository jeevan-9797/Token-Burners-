# ChainProof Vercel preview

The deployment branch starts at the normal merge of [audit PR #1](https://github.com/jeevan-9797/Token-Burners-/pull/1). The dedicated Vercel project is `innovators23/chainproof-token-burners` on Hobby. Keep Vercel Authentication enabled and deploy to Preview. Leave `VITE_API_BASE_URL` unset until an authenticated HTTPS backend is available. The preview renders the real benchmark from the repository and an explicit disconnected state for scans.

## Build

Link only the dedicated project. Build from the repository root so Vite can read `benchmarks/risk_model_results.json` outside `web/`. The root `vercel.json` uses the frontend lockfile, writes to `web/dist`, and defines SPA rewrites. For a local check run:

```powershell
npm --prefix web ci --ignore-scripts --no-audit --no-fund
npm --prefix web run build:vercel
```

The Vercel build accepts an explicit HTTPS DNS origin as the browser API URL. A missing or invalid origin never falls back to the viewer's local API. Put database credentials, service role keys, Sandbox credentials, signing keys and connection strings in server-side secret storage only.

Vercel requires the first deployment on a new project to target Production. For a first staged test, obtain approval, confirm Vercel Authentication, then deploy with `--prod --skip-domain`. That flag leaves production aliases unassigned. Use the protected unique URL to test the build. Promotion remains gated on the complete product and security checks. [Vercel staging workflow](https://vercel.com/docs/deployments/environments)

## Account steps for the full service

1. Sign in to Supabase and select a Free organization with an unused active project slot. Create a Free project dedicated to ChainProof, or connect the Supabase plugin so its organization and available plan can be checked. Leave paid options and trials untouched.
2. Configure invite-only Supabase Auth and provide the project URL and publishable key through the deployment configuration. Keep database credentials in the backend secret store. The PostgreSQL adapter, ownership and quota checks still need implementation and verification before wiring the API.
3. Verify the cloud Sandbox worker or nominate a Docker-enabled teammate to operate the private fallback in [Cloud architecture](CLOUD_ARCHITECTURE.md). The hosted preview can connect only after the real service passes authorization and isolation checks.

[Vercel deployment protection](https://vercel.com/docs/deployment-protection) · [Supabase Free limits](https://supabase.com/pricing)
