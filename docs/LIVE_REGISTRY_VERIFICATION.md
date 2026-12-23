# Live registry verification

The release workflow submits exact package versions to a real Uvicorn process twice, once over HTTP and once through the Chromium dashboard. Both scans use published registry digests and the local Docker worker. The audit compares the behavior results and checks that browser downloads match the stored report. OSV runs separately after analysis.

## Observed public updates

These are point-in-time measurements from the first expanded run. The audit keeps actual classifications and elapsed time from the service. Browser time includes navigation to the persisted report.

| Ecosystem | Package | Update | Verdict | Coverage | OSV advisories | HTTP / browser ms |
| --- | --- | --- | --- | --- | ---: | ---: |
| npm | is-number | 6.0.0 → 7.0.0 | 0 ALLOW | complete | 0 | 5,948 / 1,465 |
| npm | lodash | 4.17.19 → 4.17.20 | 25 WARN | partial | 4 | 2,392 / 2,547 |
| npm | axios | 1.6.0 → 1.7.0 | 31 WARN | partial | 34 | 2,164 / 2,514 |
| npm | express | 4.18.2 → 4.21.2 | 25 ALLOW | complete | 0 | 2,135 / 1,663 |
| PyPI | six | 1.16.0 → 1.17.0 | 0 WARN | partial | 0 | 1,188 / 1,799 |
| PyPI | requests | 2.31.0 → 2.32.3 | 0 WARN | partial | 4 | 1,160 / 1,344 |
| PyPI | urllib3 | 1.26.18 → 2.2.3 | 0 WARN | partial | 16 | 1,422 / 1,792 |

WARN may come from incomplete provenance rather than a high behavior score. A low behavior score and a known advisory can coexist. The workflow requires verified integrity records for every acquired version and captures digests, evidence, explanations, reasons, coverage, standards, and advisory data in `live-observations.json`. A count of zero alone cannot distinguish a complete empty OSV lookup from unavailable data. Use the saved lookup status. [Initial audit run and artifact](https://github.com/jeevan-9797/Token-Burners-/actions/runs/51265219848)

## Edge cases

The live suite also submits a scoped npm addition and a downgrade, tests invalid names and ecosystems, and checks a missing release through both the API and browser. The first run reproduced a false rejection of `@types/is-number@7.0.5`. Its digest-verified archive uses `is-number/` rather than `package/`. The extractor now accepts one consistent root matching either the verified package's leaf name or `package`. Existing member, traversal and resource restrictions are retained.

Outage and saturation coverage use inert controlled tests for upstream registry failure, Docker unavailable, timeout, registry busy, and OSV failure. They verify typed responses, persisted outcomes and empty history on technical scan failures. The tests do not interrupt a public service.

Run `CHAINPROOF_BROWSER_LIVE=true CHAINPROOF_AUDIT_EVIDENCE=true npm run test:e2e` from `web/` on a POSIX Docker host with the application built and Chromium installed. The CI archive includes browser screenshots, per-case reports and timings, and isolation evidence.
