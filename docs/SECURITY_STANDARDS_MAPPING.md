# Security standards mapping

Associations describe specific ChainProof behavior. An implemented association means the listed signal is emitted and supported by evidence. Partial alignment means a tool capability supports part of an organizational outcome or practice. Future items appear here for planning. ChainProof makes no certification or compliance claim.

## OWASP Top 10:2025

| Category | Status | Evidence and scope |
| --- | --- | --- |
| A03:2025 Software Supply Chain Failures | Implemented | A changed dependency introduced an install hook, credential-path access, environment access, process launch, network call or obfuscation indicator, or comparable package provenance changed. The mapping carries the relevant analyzer evidence and signal type. Clean changes and missing provenance alone receive no A03 tag. [Official A03 entry](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/) |
| A08:2025 Software or Data Integrity Failures | Implemented | An actual artifact digest mismatch aborts the scan. The HTTP 502 error contains the `INTEGRITY_MISMATCH` signal and the mapping. No dependency result is persisted for the aborted scan. [Official A08 entry](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/) |

## NIST Cybersecurity Framework 2.0

Scope is the February 2024 final CSF 2.0 publication. [NIST CSWP 29](https://doi.org/10.6028/NIST.CSWP.29)

| Subcategory | Status | How ChainProof supports it |
| --- | --- | --- |
| ID.RA-07 | Partial | Lockfile and requirements deltas identify affected dependency versions. Reports assess and record those changes. Enterprise change tracking and exception management are outside the scan. |
| ID.RA-09 | Partial | Verified registry artifacts record their digest and the comparison source. This covers digest checking before analysis. Publisher authentication, signed provenance, and hardware are outside this implementation. |
| ID.RA-06 | Partial | Evidence, severity and template guidance prioritize and communicate review or hold actions. Organizations choose and track the response. |
| DE.CM-09 | Future | Runtime monitoring of software and data can detect adverse events. Static analysis of an isolated snapshot covers a different scope. |

## NIST Secure Software Development Framework

Scope is the February 2022 final SSDF 1.1, SP 800-218. [NIST SP 800-218](https://doi.org/10.6028/NIST.SP.800-218)

| Task | Status | How ChainProof supports it |
| --- | --- | --- |
| PW.4.4 | Partial | Static suspicious-behavior evidence, artifact verification, and optional known-vulnerability checks support review of acquired third-party software against an organization's security requirements. A finding records evidence for review and offers a decision or action. Verification throughout the full component lifecycle remains organizational work. |
| RV.2.2 | Future | ChainProof provides review guidance. Planning and implementing vulnerability responses requires a remediation workflow with ownership and verification. |

Reports store supporting analyzer evidence where it exists. Other mapped signals refer to existing report facts such as the verified artifact records. Synthetic fixture output omits runtime standards tags.
