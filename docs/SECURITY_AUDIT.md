# Security audit

This review covers the controlled ChainProof environment. The tests use real analyzer execution and inert artifacts for isolation and failure probes.

| Severity | Finding | Status |
| --- | --- | --- |
| Critical | No critical defect was confirmed within the audited local and CI scope. | Scope-limited |
| High | The API has no authentication or report ownership. Any client that can reach it can submit a scan and retrieve reports from the shared store. | Public deployment blocker |
| High | The backend can access the host Docker engine. Containers share a kernel or VM. A public service needs a dedicated worker boundary with controlled engine access and hardened deployment. | Public deployment blocker |
| Medium | Scan concurrency and artifact bounds exist, but there are no authenticated request quotas, global ingress limits or storage retention controls. | Public deployment blocker |
| Medium | Repository settings do not require the PR gate on `main`. | Maintainer configuration required |
| Low | The browser's cancel control interrupts the UI request. The backend can finish and persist the report after the client leaves. | UI now discloses this behavior |

## Checks

- **Isolation and candidate execution.** The real worker probe checks the loopback-only network namespace, non-root UID/GID, read-only filesystem and inputs, dropped capabilities, no new privileges, cgroup limits, no inherited host marker, and no Docker socket. It checks removal after success and timeout. Candidate code is parsed by the worker. A harmless top-level raise acts as a canary for accidental execution. [Docker security model](https://docs.docker.com/engine/security/)
- **Registry and archives.** Release acquisition restricts hosts, validates HTTPS destinations and public DNS addresses, verifies published digests, and bounds archive extraction. Inert tests cover unsafe members, aggregate limits and quarantine of incomplete reports. Digest verification establishes correspondence with published metadata.
- **API, browser and storage.** Strict request models and typed failures prevent technical errors becoming verdicts. Exact-origin CORS is a browser control. Escaping and safe links protect report display and exports within the tested cases. The SQLite store rejects duplicate IDs, persists successful scans and preserves historical downloads.
- **Secrets and data.** A targeted pattern scan of tracked text found no common private key, GitHub token or AWS access key signatures. This is a targeted check. Audit databases are temporary. Live registry evidence contains public package names, digests and report metadata.
- **Locked dependencies.** Live `uv audit --locked` returned no known vulnerabilities or adverse statuses across 36 locked Python packages. `npm audit` returned zero vulnerabilities for the frontend lockfile. These are point-in-time advisory lookups.
- **Standards.** OWASP and NIST tags explain the supporting evidence and scope. CVSS measures known vulnerability severity separately from review priority. The benchmark is explicitly labelled synthetic. [Standards mapping](SECURITY_STANDARDS_MAPPING.md) · [Risk model validation](RISK_MODEL_VALIDATION.md)
