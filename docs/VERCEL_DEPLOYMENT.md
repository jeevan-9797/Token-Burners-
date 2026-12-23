# ChainProof Vercel preview

The dedicated Hobby project is `innovators23/chainproof-token-burners`. Keep Vercel Authentication enabled for Preview and use the unique deployment URL during verification. The initial [protected dashboard build](https://chainproof-token-burners-fjwzh9bl0-innovators23.vercel.app) came from commit `05fcd943a2a8c093ab91da0ae114f42390f41d84` and has no production alias.

## Build

Link only the dedicated project. Build from the repository root so Vite can read `benchmarks/risk_model_results.json` outside `web/`. The root `vercel.json` uses the frontend lockfile, writes to `web/dist`, and defines SPA rewrites. For a local check run:

```powershell
npm --prefix web ci --ignore-scripts --no-audit --no-fund
npm --prefix web run build:vercel
```

Set `VITE_API_BASE_URL=same-origin` for the combined Vite and FastAPI Preview. The browser calls `/health` and `/v1/*` on the frontend origin. Vite also accepts an explicit HTTPS DNS origin for a separately hosted authenticated API. The cloud build uses a lockfile-derived `requirements.txt` with the `cloud` extra. Generate it inside a clean staging directory containing the tracked `api`, `chainproof`, `web`, `benchmarks/risk_model_results.json`, and `vercel.json` at the verified commit.

```powershell
uv export --locked --extra cloud --no-dev --no-emit-project --format requirements.txt --output-file "$stage/requirements.txt"
vercel link --cwd "$stage" --scope innovators23 --project chainproof-token-burners --yes
vercel deploy --cwd "$stage" --scope innovators23 --environment preview --yes
```

Vercel required the first deployment to target its Production environment. The approved first build used `--prod --skip-domain`, which left production aliases unassigned. Use the protected unique URL for testing. Promotion requires live backend, worker, authorization, and persistence checks. [Vercel staging workflow](https://vercel.com/docs/deployments/environments)

## Preview configuration

| Preview variable | Value |
| --- | --- |
| `CHAINPROOF_CLOUD_PROJECT_REF` | Supabase project reference |
| `CHAINPROOF_CLOUD_PUBLISHABLE_KEY` | Supabase publishable key for Auth verification |
| `CHAINPROOF_CLOUD_DATABASE_URL` | Secret transaction-pooler DSN for the restricted runtime login |
| `CHAINPROOF_CLOUD_SANDBOX_SNAPSHOT_ID` | Fresh snapshot of the locked, trusted worker |
| `VITE_SUPABASE_URL` | Supabase project HTTPS URL |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | Supabase publishable key for browser sign-in |
| `VITE_API_BASE_URL` | `same-origin` |

Apply [the reviewed migration](../deploy/supabase/001_chainproof.sql) before provisioning a runtime login. Grant only `chainproof_writer` and use the project-specific username with the transaction pooler. The store verifies the pooler hostname and certificate against the [Supabase root CA](https://supabase.com/docs/guides/platform/ssl-enforcement). Keep the DSN in Vercel's Preview secret store. The worker inherits no application secret environment and has deny-all networking.

Configure invite-only Supabase Auth and verify sign-in with two authorized users. A release requires live npm and PyPI scans, owner-only history, all three exports, and an anonymous-request denial check at both deployment and application boundaries. Deploy an updated worker snapshot before the old snapshot expires. Until a verified deployment has approval for promotion, use the protected Preview URL.

[Vercel deployment protection](https://vercel.com/docs/deployment-protection) · [Supabase Free limits](https://supabase.com/pricing)
