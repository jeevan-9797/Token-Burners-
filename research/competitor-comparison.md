# Dependency security tools: documented comparison

**Sources checked:** official product documentation only  
**Access date for each tool:** 2026-12-22 (UTC)

This comparison summarizes what the linked documentation says. Product documentation changes over time; the access date records when these pages were reviewed. “Not documented” means the linked documentation does not describe the behavior. It is not a claim that the product cannot do it.

## At a glance

| Comparison area | GitHub Dependency Review | OSV-Scanner | Socket |
| --- | --- | --- | --- |
| Dependency and advisory matching | Compares dependency changes across a pull request and shows known-vulnerability information for added or updated dependencies. It includes indirect lockfile changes and supports the ecosystems in GitHub’s dependency graph. ([overview](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review)) | Extracts packages from supported source manifests, lockfiles, SBOMs, and container artifacts, then matches them against OSV vulnerability data. ([OSV-Scanner overview](https://google.github.io/osv-scanner/), [supported artifacts](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/)) | The GitHub App compares supported dependency files from the base and proposed merge; its PR alerts report dependency risks. Socket also documents package metadata, maintainer signals, and known-malware detection. ([PR scanning](https://docs.socket.dev/docs/socket-for-github-pull-request-scanning), [GitHub guide](https://docs.socket.dev/docs/socket-for-github), [FAQ](https://docs.socket.dev/docs/faq)) |
| Changed package behavior | The reviewed Dependency Review docs describe dependency-file changes and vulnerability/license review. Package-code behavior change analysis is not described in those docs. ([overview](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review)) | The reviewed OSV-Scanner docs describe package/version vulnerability scanning and call analysis. They do not describe detecting newly introduced package behaviors such as install scripts. ([source scanning](https://google.github.io/osv-scanner/usage/scan-source)) | Socket documents alerts for security-relevant package changes, including a new install script in an added package or a new version, obfuscated code, telemetry, and use of privileged APIs. ([GitHub guide](https://docs.socket.dev/docs/socket-for-github), [FAQ](https://docs.socket.dev/docs/faq)) |
| Reachability or call tracing | The reviewed Dependency Review pages do not describe application call tracing. This is an undocumented area in these sources, not a capability judgment. ([overview](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review)) | Call analysis can mark vulnerable code as called or unexecuted. The docs describe Go analysis and experimental Rust analysis; the Go implementation uses govulncheck. ([source scanning](https://google.github.io/osv-scanner/usage/scan-source), [output](https://google.github.io/osv-scanner/output/)) | Socket documents dependency, precomputed, and full-application reachability. Full application reachability traces from application code to vulnerable functions and can provide call paths and file locations. ([reachability](https://docs.socket.dev/docs/reachability-analysis), [full application reachability](https://docs.socket.dev/docs/sca-reach-full)) |
| PR decision or enforcement | The action fails by default when it finds a vulnerable package; merge blocking depends on requiring the check. Severity, license, and scope settings can customize failure conditions. ([overview](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review), [customization](https://docs.github.com/en/code-security/tutorials/secure-your-dependencies/customize-dependency-review-action)) | The PR workflow compares target-branch and feature-branch scans and reports new vulnerabilities. Its docs say the default PR check warns; repositories can configure merge protection. ([GitHub Action](https://google.github.io/osv-scanner/github-action/)) | The PR check follows policy: Block fails, Warn comments but passes, and Monitor/Ignore are not shown in the PR. Branch protection is needed to block merging on failure. ([PR scanning](https://docs.socket.dev/docs/socket-for-github-pull-request-scanning)) |
| Reviewer evidence | The rich PR diff can show change type, version/range, release age, dependents, license, vulnerability description and ID, severity, and fixed version. ([reviewing dependency changes](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/reviewing-dependency-changes-in-a-pull-request)) | Output can include OSV advisory URLs/IDs, CVSS, ecosystem, package/version, fixed version, and source path. PR results can appear as GitHub annotations on the Files changed tab; SARIF is also documented. ([output](https://google.github.io/osv-scanner/output/), [GitHub Action](https://google.github.io/osv-scanner/github-action/)) | Socket documents PR comments with a dependency overview and alerts. Its GitHub guide describes links to the exact install script; full-application reachability reports may include call paths and file locations. ([PR scanning](https://docs.socket.dev/docs/socket-for-github-pull-request-scanning), [GitHub guide](https://docs.socket.dev/docs/socket-for-github), [full application reachability](https://docs.socket.dev/docs/sca-reach-full)) |

## GitHub Dependency Review

**Accessed:** 2026-12-22 (UTC)

**Official sources**

- [Dependency review overview](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review)
- [Reviewing dependency changes in a pull request](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/reviewing-dependency-changes-in-a-pull-request)
- [Customizing the dependency review action](https://docs.github.com/en/code-security/tutorials/secure-your-dependencies/customize-dependency-review-action)

**Documented capabilities and scope**

Dependency Review presents a rich diff for pull requests that change package manifests or lockfiles. It identifies added, updated, and removed dependencies, including indirect lockfile dependencies, and shows vulnerability information for added or updated versions. The feature follows the ecosystems supported by GitHub’s dependency graph. ([overview](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review))

The review view can expose version or range, release age, project dependents, license when available, and vulnerability description, CVE/GHSA ID, severity, and fixed version. ([PR review guide](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/reviewing-dependency-changes-in-a-pull-request))

The Dependency Review Action can be used as a PR check. GitHub documents severity thresholds, license allow/deny rules, and dependency-scope failure settings. A failed check only blocks merging if repository rules require it. ([action overview](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review), [customization guide](https://docs.github.com/en/code-security/tutorials/secure-your-dependencies/customize-dependency-review-action))

**Unclear or not described in the sources reviewed**

These pages focus on changes represented in GitHub’s dependency graph and associated vulnerability/license metadata. They do not describe package-code behavior analysis or application call tracing. This comparison makes no conclusion about capabilities outside those pages.

## OSV-Scanner

**Accessed:** 2026-12-22 (UTC)

**Official sources**

- [OSV-Scanner overview](https://google.github.io/osv-scanner/)
- [Supported artifacts and manifests](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/)
- [Project source scanning and call analysis](https://google.github.io/osv-scanner/usage/scan-source)
- [Output formats and findings](https://google.github.io/osv-scanner/output/)
- [GitHub Action](https://google.github.io/osv-scanner/github-action/)

**Documented capabilities and scope**

OSV-Scanner is documented as a frontend to the OSV database. Source scanning extracts packages from supported manifests, lockfiles, and SBOMs; image scanning extracts package artifacts from container images. The supported-artifacts page lists numerous ecosystems and formats, including npm lockfiles, Python lockfiles, Go modules, Cargo, and container package inventories. ([overview](https://google.github.io/osv-scanner/), [supported artifacts](https://google.github.io/osv-scanner/supported-languages-and-lockfiles/))

The GitHub PR workflow compares a vulnerability scan of the target branch with one of the feature branch and reports vulnerabilities introduced by the feature branch. Its documentation says the default PR check warns; workflows can be configured with merge protection. ([GitHub Action](https://google.github.io/osv-scanner/github-action/))

For call analysis, the docs say Go is enabled by default and identify govulncheck as the Go implementation. Rust call analysis is explicitly marked experimental and has documented build/toolchain limitations. The docs describe called/unexecuted analysis output. ([source scanning](https://google.github.io/osv-scanner/usage/scan-source), [output](https://google.github.io/osv-scanner/output/))

Reviewer outputs include advisory IDs/aliases, CVSS where available, package ecosystem/name/version, fixed version, and source path; PR annotations and SARIF are documented. ([output](https://google.github.io/osv-scanner/output/), [GitHub Action](https://google.github.io/osv-scanner/github-action/))

**Unclear or not described in the sources reviewed**

The reviewed pages document call analysis as a vulnerability-reachability feature, rather than package behavior change detection. They do not describe a PR analysis that flags a newly introduced package capability such as a new install script. The docs do not establish call-analysis coverage or accuracy across all ecosystems, so no broader coverage claim is made here.

## Socket

**Accessed:** 2026-12-22 (UTC)

**Official sources**

- [Socket for GitHub](https://docs.socket.dev/docs/socket-for-github)
- [How pull request scanning works](https://docs.socket.dev/docs/socket-for-github-pull-request-scanning)
- [Socket FAQ](https://docs.socket.dev/docs/faq)
- [Reachability Analysis](https://docs.socket.dev/docs/reachability-analysis)
- [Full application reachability](https://docs.socket.dev/docs/sca-reach-full)

**Documented capabilities and scope**

Socket for GitHub reads supported dependency files from selected repositories and compares dependency sets from a pull request’s base and proposed merge. Socket describes static analysis of open-source packages and package dependencies for supply-chain signals including install scripts, obfuscated code, telemetry, and privileged API use. Its docs specifically describe identifying an install script newly added with a package or newly introduced by a package update. ([GitHub guide](https://docs.socket.dev/docs/socket-for-github), [FAQ](https://docs.socket.dev/docs/faq))

Socket documents three reachability modes: dependency reachability, precomputed reachability, and full application reachability. The full mode analyzes application and dependency code to trace calls to vulnerable functions; the report may include call paths and file locations. The reachability docs list ecosystem support by mode, with differences across modes and tiers. ([reachability analysis](https://docs.socket.dev/docs/reachability-analysis), [full application reachability](https://docs.socket.dev/docs/sca-reach-full))

For PR checks, Block alerts fail the Socket check, Warn alerts are commented on while the check passes, and Monitor/Ignore alerts are not shown on the PR. Socket says a check can be Neutral if it could not read every dependency file. Branch protection is needed for a failed check to block a merge. ([PR scanning](https://docs.socket.dev/docs/socket-for-github-pull-request-scanning))

**Unclear or not described in the sources reviewed**

The documentation describes multiple alert classes and reachability modes, but the reviewed pages do not establish a measured cross-tool accuracy comparison. They also do not provide a single, complete coverage guarantee for every package signal, ecosystem, or call path. This document therefore records documented modes and outputs without turning vendor claims into comparative accuracy conclusions.

## Interpretation (not product fact)

The products overlap in dependency-change review and PR policy, but the official docs emphasize different documented evidence: GitHub emphasizes dependency-graph diffs and advisory/license context; OSV-Scanner emphasizes OSV matching with CLI/CI output and selective call analysis; Socket emphasizes package supply-chain signals and has separately documented dependency and application reachability modes.

For ChainProof positioning, the research supports comparing workflow fit, behavior-change visibility, call-path evidence, supported ecosystems, and enforcement configuration. It does not support a claim that ChainProof is unique, that another tool lacks an undocumented feature, or that any product is more accurate. Those claims would need broader evidence or controlled measurements on the same inputs.