# Registry acquisition

Registry scans compare exact dependency versions using the existing manifest delta and risk policy. The backend requests release metadata, downloads each old and new artifact, verifies its digest, and extracts it into a disposable directory. Docker then runs the same static analyzer used for prepared snapshots. Only a completed scan is saved. Added dependencies omit the old snapshot.

## Supported registries

- **npm** uses exact release metadata from `registry.npmjs.org` for scoped and unscoped package names. Its tarball source must stay on that host. The client checks published Subresource Integrity (SRI) or the legacy SHA-1 shasum if the release has no SRI. A supplied v3 lockfile `integrity` value is checked independently for the matching installation path and version. The backend ignores lockfile `resolved` URLs. [npm registry API](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md) · [npm lockfile format](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/)
- **PyPI** uses the exact-release JSON API at `pypi.org` and downloads wheels from `files.pythonhosted.org`. It verifies the selected file's published SHA-256. The selector prefers non-yanked portable wheels, then orders supported filenames lexically. Consequently a platform wheel may be analyzed even when it could not run on the host. Source-only and yanked-only releases return `UNSUPPORTED_DISTRIBUTION`. [PyPI JSON API](https://docs.pypi.org/api/json/)

A registry or lockfile digest verifies the artifact bytes against that source. Reports record the computed SHA-256, approved source host, exact version, and checked authorities. Publisher identity, signatures, and attestations are outside this verification. Missing repository or maintainer metadata produces partial coverage and names the unavailable field. A change is scored only when the relevant registry field is available for both versions. Artifact-supplied metadata cannot stand in for registry provenance.

## Request and extraction limits

Use `CHAINPROOF_REGISTRY_ENABLED=true` with real mode and configured SQLite storage. The official host allowlist is fixed. TLS authenticates the original host after the client resolves and connects to a checked public IPv4 address. Each redirect must satisfy the original allowlist. Proxies, implicit ports other than HTTPS, URLs with credentials or queries, and private destinations are disallowed.

| Setting | Default |
| --- | --- |
| `CHAINPROOF_REGISTRY_TIMEOUT_SECONDS` | 12 seconds per metadata or download attempt |
| `CHAINPROOF_REGISTRY_ARTIFACT_BYTES` | 16 MiB per compressed artifact |
| `CHAINPROOF_REGISTRY_EXTRACTED_BYTES` | 64 MiB per extracted artifact |
| `CHAINPROOF_REGISTRY_MAX_DEPENDENCIES` | 10 changes per scan |
| `CHAINPROOF_REGISTRY_CONCURRENCY` | 2 simultaneous registry scans per service process |

The request deadline includes DNS, connection, TLS, and streaming. Transient responses and timeouts get up to two retries. Each scan downloads sequentially. Metadata has a 2 MiB cap. Each archive has a 5,000-member ceiling and a 16 MiB per-file ceiling. npm gzip expansion also has a bounded envelope for tar headers and padding. Extraction rejects links, unsafe or ambiguous paths, overlapping destinations, special files, and malformed archives. Temporary workspaces are cleaned on success and failure. This phase has no disk cache.

Failures return a typed error and leave scan history unchanged. A completed scan with unresolved manifest entries or incomplete analyzer coverage can produce WARN or BLOCK. Registry and download timing events are in the structured scan log.
