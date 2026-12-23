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
| `CHAINPROOF_CLOUD_SANDBOX_SNAPSHOT_ID` | Verified non-expiring snapshot of the locked worker |
| `VITE_SUPABASE_URL` | Supabase project HTTPS URL |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | Supabase publishable key for browser sign-in |
| `VITE_API_BASE_URL` | `same-origin` |

Apply [the reviewed migration](../deploy/supabase/001_chainproof.sql) before provisioning a runtime login. Grant only `chainproof_writer` and use the project-specific username with the transaction pooler. The store verifies the pooler hostname and certificate against the [Supabase root CA](https://supabase.com/docs/guides/platform/ssl-enforcement). Keep the DSN in Vercel's Preview secret store. The worker inherits no application secret environment and has deny-all networking.

Configure invite-only Supabase Auth and verify sign-in with two authorized users. A release requires live npm and PyPI scans, owner-only history, all three exports, and an anonymous-request denial check at both deployment and application boundaries. Until a verified deployment has approval for promotion, use the protected Preview URL.

## Worker lifecycle

Build a candidate snapshot from the committed source when the analyzer, worker, or its locked dependencies change. The trusted build allows only the Python package index, installs hash-locked dependencies, blocks egress before snapshotting, and stops and removes its build VM. Snapshot retention is indefinite. Each scan creates one 1-vCPU, 2-GiB, non-persistent VM with a 22-second lifetime, no exposed ports, and deny-all egress. There is no keepalive or scheduled rebuild.

```powershell
./scripts/build_vercel_worker.ps1 -Project chainproof-token-burners -Scope innovators23
vercel sandbox snapshots list --project chainproof-token-burners --scope innovators23
```

Inspect the candidate with `vercel sandbox snapshots get <id>` and verify its retention in the project before updating the Preview variable. Keep the current verified snapshot and one rollback snapshot. Before building a third, retire the oldest one after verifying no deployment that you intend to keep uses it. Pinning the prior ID and redeploying restores the previous worker. If a snapshot is unavailable, registry requests fail closed until the configured snapshot is restored.

The existing 24-scan daily application budget allows at most 744 worker sessions over 31 days. At the 22-second cap that is under 4.55 vCPU-hours and 9.1 GiB-hours before worker builds and unrelated team usage. Even two roughly 200 MiB worker snapshots use a small portion of Hobby's 15 GB snapshot allocation. Check the team usage before rotating and keep the dedicated project on Hobby. Supabase Free accommodates this verification workload and retains bounded report payloads for up to 30 days. [Vercel Sandbox limits](https://vercel.com/docs/sandbox/pricing) · [Supabase Free limits](https://supabase.com/pricing)

[Vercel deployment protection](https://vercel.com/docs/deployment-protection) · [Supabase Free limits](https://supabase.com/pricing)
