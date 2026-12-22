# Known vulnerabilities and CVSS

The behavior score measures review priority on a 0–100 scale. A CVSS score reports severity on a 0–10 scale for a known vulnerability. An advisory can appear on an ALLOW report. The frontend should keep the policy badge and advisory display independent. Advisory results have no input into scoring, decision thresholds, explanations or coverage.

## Enable and verify

Add `CHAINPROOF_ADVISORY_LOOKUP_ENABLED=true` to an existing registry-enabled environment. The default is false. Registry analysis still requires the Docker worker. The API and registry CLI look up the exact resolved target version after core analysis succeeds. The request sends only the canonical package name, ecosystem and target version. Prepared snapshots, packaged demonstrations and fixture mode never send queries.

```http
POST /v1/registry-scans
Content-Type: application/json

{"ecosystem":"npm","package":"lodash","old":"4.17.19","new":"4.17.20"}
```

The backing service issues `POST https://api.osv.dev/v1/query` with `{"package":{"name":"lodash","ecosystem":"npm"},"version":"4.17.20"}`. PyPI uses `"PyPI"` in the OSV request and `"pypi"` on the ChainProof API. [Official OSV exact-version endpoint](https://google.github.io/osv.dev/post-v1-query/)

## Response fields

Each `dependencies[i].advisory_lookup` can contain `source: "OSV"`, `status`, and `advisories`. Each advisory has `advisory_id`, `cve_ids`, `ecosystem`, `package`, `version`, `reference_url` and `cvss`. CVSS entries contain `version`, the published `vector`, a numeric `score` and `score_source: "calculated_from_published_vector"`. The version identifies the Base scoring calculation for CVSS 2.0, 3.0 and 3.1. CVSS 4.0 uses the score produced for the published vector, including Threat or Environmental metrics when specified. ChainProof uses the locked `cvss` library. Unknown or invalid vectors are omitted and advisories can have no usable severity. Only advisory-level OSV severity entries are consumed. [OSV schema](https://ossf.github.io/osv-schema/) · [FIRST CVSS v4.0 specification](https://www.first.org/cvss/v4.0/specification-document)

A complete result has no truncation detected in the queried response. Withdrawn entries are omitted. Incomplete pages, a record cap or invalid advisory records yield `partial`. TLS, rate limiting, timeout, oversized or unparsable responses yield `unavailable`. Requests are bounded to a three-second deadline and 1 MiB per distinct target in a scan, with no retries or redirects. The lookup captures advisory data available at scan time. Historical reports read the stored snapshot and perform no refresh. The service uses a trusted upstream exact-version match, and advisory completeness depends on OSV's data.
