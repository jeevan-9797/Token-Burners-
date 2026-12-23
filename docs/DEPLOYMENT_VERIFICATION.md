# Deployment verification

## Baseline

Audit PR #1 merged at `7164c6bab42dcaeb816dc5951adca22e5b3f1f0a`. Its reviewed head passed 309 backend tests, 37 frontend tests and three Chromium checks. The Docker-enabled job tested nine live comparisons, including the lodash advisory comparison and scoped npm addition. These results verify the Docker baseline. [Audit Docker results](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51266116195) · [Pull-request results](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51266121947)

## Verification on the deployment branch

- Vercel Authentication was enabled on the dedicated project. The CLI refused the first Preview deploy because a new project's first build must target Production. The project remains undeployed pending approval for a first staged build with `--prod --skip-domain`. No production domain was assigned. [Vercel first deployment behavior](https://vercel.com/docs/deployments/environments)
- The Vercel-mode build passed local Chromium checks on the home page, history error, and direct benchmark route. It sent no API requests with the backend unset. The deployment branch also passed 309 backend tests, 39 frontend unit tests, both linters and the Docker-enabled browser workflow. The local Docker workflow is separate from hosted verification. [Deployment branch CI](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51274233914)
- One short non-persistent Sandbox probe confirmed blocked TCP egress and absence of a Docker socket and application secret markers. A separate Sandbox installed only locked, hash-checked Python dependencies, applied deny-all networking, then returned **51 WARN** from the existing static analyzer on the prepared review case. Both were removed. An earlier compatibility attempt hit a Windows drive-letter parsing error in the copy command and was also removed. Full worker resource controls and the hosted registry-to-Sandbox-to-database path are unverified.
- Supabase connectivity, RLS, session expiry, per-user quotas, and hosted downloads require a confirmed Free project and working application adapters. Keep the API undeployed until those checks pass.

Three non-persistent Sandbox sessions were created, including the transfer retry. They used one vCPU each and were capped at 45, 120 and 120 seconds, respectively. These caps bound the probes to 0.08 vCPU-hours and approximately 0.16 GB-hours of provisioned memory. Actual usage can be lower. No snapshots or drives were created. The estimated incremental cost is **$0** on Hobby. [Sandbox Hobby quotas](https://vercel.com/docs/sandbox/pricing)
