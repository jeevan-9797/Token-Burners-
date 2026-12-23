# Deployment verification

## Baseline

Audit PR #1 merged at `7164c6bab42dcaeb816dc5951adca22e5b3f1f0a`. Its reviewed head passed 309 backend tests, 37 frontend tests and three Chromium checks. The Docker-enabled job tested nine live comparisons, including the lodash advisory comparison and scoped npm addition. These results verify the Docker baseline. [Audit Docker results](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51266116195) · [Pull-request results](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51266121947)

## Scope of preview verification

- Check Vercel Authentication before deployment. Validate that unauthenticated requests are denied and authenticated requests can load the HTML, assets and the direct benchmark route.
- Build and test the hosted mode separately from the normal local development build. Hosted mode never defaults to localhost.
- Sandbox feasibility probe uses one short, non-persistent instance, deny-all networking, no ports or application secrets, and automatic removal. It checks blocked TCP egress and absence of a Docker socket. Full worker resource controls and the registry-to-Sandbox-to-database path are unverified.
- Supabase connectivity, RLS, session expiry, per-user quotas, and hosted downloads require a confirmed Free project and working application adapters. Keep the API undeployed until those checks pass.

The estimated incremental cost of the protected Hobby preview and bounded probe is **$0** within Hobby limits. Usage is measured separately from the rest of the workspace. No production deployment or paid feature is required for this verification. [Sandbox Hobby quotas](https://vercel.com/docs/sandbox/pricing)
