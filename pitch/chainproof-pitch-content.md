# ChainProof pitch content draft

**Status:** seven-slide content source; deck rebuilt with Jeevan latest integration results  
**Audience:** hackathon judges  
**Submission deadline:** 24 December 2026  
**Story:** show the reviewer problem, how evidence leads to a decision, what the controlled fixtures establish, and what still needs validation.

## Slide 1 — A dependency update can add risky behavior

**Message to remember**  
A small version update can add install-time behavior that deserves review.

**Proposed slide text**

> **A dependency update can change what runs**  
> demo-lib 1.0.0 → 1.0.1  
> Synthetic fixture: a new install hook appears in the package  
> **Review the behavior change, not only the version number**

**Speaker notes**  
Start with a familiar patch: one dependency moves from 1.0.0 to 1.0.1. In the checked-in synthetic hook case, the new package manifest adds an install script. That is a behavior change a reviewer may want surfaced before accepting the update. This example is synthetic; it does not show a malicious package or a live registry artifact.

**Evidence and sources**

- contracts/hook.json marks the report synthetic, shows the package upgrade from 1.0.0 to 1.0.1, and records NEW_HOOK with evidence at package.json:5.
- chainproof/services/demo_cases/hook/head/package.json contains the fixture install script, echo synthetic fixture.
- research/competitor-comparison.md summarizes Socket’s documented examples of new install scripts as package behavior signals. This is context from vendor documentation, not a ChainProof accuracy or uniqueness claim.

**Visual idea**  
An editable before/after package card: old version on the left, one highlighted install line on the right. Label it synthetic fixture. Avoid an actual code execution animation or malware imagery.

## Slide 2 — The reviewer needs a decision with evidence

**Message to remember**  
A decision is useful when the reviewer can see what changed, why it matters, and where uncertainty remains.

**Proposed slide text**

> **What should the reviewer decide?**
>
> - What changed?
> - What can it reach?
> - What evidence supports the finding?
> - Should policy allow, warn, or block?

Small comparison caption: **Existing tools overlap in dependency review and PR policy; their docs emphasize different evidence.**

**Speaker notes**  
Keep the decision centered on four questions. The report contract gives the reviewer a decision, dependency change, coverage, reachability, reasons, and evidence. Our comparison of official docs shows overlapping workflows: GitHub Dependency Review documents dependency diffs and advisory or license context; OSV-Scanner documents OSV matching and selective call analysis; Socket documents package behavior signals and reachability modes. These are documented scope summaries, not an accuracy ranking. Lack of a behavior in a page we reviewed is not proof the product cannot do it.

**Evidence and sources**

- contracts/report.schema.json defines the report structure and the ALLOW, WARN, and BLOCK decision values; dependency reports include coverage, reachability, reasons, and evidence.
- contracts/hook.json is a concrete example with BLOCK, complete coverage, install reachability, and evidence paths.
- [GitHub Dependency Review overview](https://docs.github.com/en/code-security/concepts/supply-chain-security/dependency-review) and [GitHub PR dependency review](https://docs.github.com/en/pull-requests/how-tos/review-pull-requests/reviewing-dependency-changes-in-a-pull-request).
- [OSV-Scanner source scanning and call analysis](https://google.github.io/osv-scanner/usage/scan-source) and [OSV-Scanner GitHub Action](https://google.github.io/osv-scanner/github-action/).
- [Socket for GitHub](https://docs.socket.dev/docs/socket-for-github) and [Socket reachability analysis](https://docs.socket.dev/docs/reachability-analysis).
- These official sources and the comparison caveats are collected in research/competitor-comparison.md (accessed 2026-12-22 UTC).

**Visual idea**  
A four-question checklist on the left and three compact, neutrally worded tool cards on the right. Keep the cards to one sourced capability line each and put links in presenter notes.

## Slide 3 — Compare versions, then show the evidence

**Message to remember**  
ChainProof compares old and new package inputs and connects the resulting evidence to a policy decision.

**Proposed slide text**

> **Old package → new package → evidence → policy**
>
> npm:demo-lib · 1.0.0 → 1.0.1  
> NEW_HOOK · package.json:5  
> BLOCK · complete coverage · install reachability  
> Stack: Python · FastAPI · Pydantic · analyzer protocol · SQLite

**Speaker notes**  
Walk from the base and head snapshots to the report. The scan service resolves the old and new snapshots for a changed dependency, builds an artifact pair, runs analysis, creates the dependency report, aggregates the decision, and saves the report. In the hook contract, the evidence points to the new install hook and the report says BLOCK. Coverage and reachability remain visible alongside the finding. The current reachability limit is one hop, so do not imply a complete call graph.

The stack in this project is Python, FastAPI, Pydantic, the analyzer interface, and SQLite report storage. The innovation angle to test is making a package capability change visible alongside a version change and attaching evidence to a policy decision. This is a product approach, not a uniqueness claim: Socket’s docs also describe package behavior signals and reachability.

**Evidence and sources**

- chainproof/services/scan.py resolves old and new snapshots, creates an ArtifactPair, analyzes it, builds dependency reports, aggregates the decision, and persists the resulting ScanReport.
- contracts/hook.json records the upgrade 1.0.0 to 1.0.1, NEW_HOOK, evidence at package.json line 5, complete coverage, install reachability, and BLOCK.
- contracts/report.schema.json defines the report fields; chainproof/services/demo_cases/hook/head/analysis.json shows the analyzer result used by the hook fixture.
- pyproject.toml lists FastAPI, Pydantic, packaging, and semver dependencies; chainproof/services/sqlite_store.py implements SQLite storage; docs/INTEGRATION_CONTRACT.md defines the analyzer and store interfaces.
- research/competitor-comparison.md documents Socket’s package behavior signals and reachability modes, so present ChainProof’s version-delta/evidence flow as an approach to validate, not as unique.
- Jyotir’s supplied limitations for this demo: reachability is one hop; dynamic behavior may remain unknown with partial coverage.

**Visual idea**  
An editable five-step flow: base snapshot → head snapshot → change analysis → evidence card → policy. Show one actual fixture evidence card with the contract fields. Do not depict artifact downloads from a registry; those inputs are a next step.

## Slide 4 — Hook versus hook_fixed

**Message to remember**  
The hook contract blocks the synthetic change; Jeevan reports that the corrected package scores 0 and allows.

**Proposed slide text**

> **Hook: BLOCK · score 70**
>
> NEW_HOOK · package.json:5  
> complete coverage · install reachability
>
> **hook_fixed: ALLOW · score 0**
>
> Jeevan-reported result  
> Approved report JSON and screenshots pending

**Speaker notes**  
Show the checked-in hook fixture and its contract report. The hook package manifest contains the synthetic install script; the contract records the blocked report and evidence. Jeevan’s latest supplied result for the corrected package is score 0, ALLOW. The repository does not contain an approved hook_fixed report JSON or demo screenshot, so show the corrected result as a team-reported status and keep its evidence panel marked pending.

**Evidence and sources**

- chainproof/services/demo_cases/hook/head/package.json contains the synthetic install script.
- contracts/hook.json contains the checked-in synthetic blocked report, score 70, and evidence.
- Jeevan’s latest verified result supplied for this pitch: corrected package score 0, decision ALLOW.
- No approved hook_fixed report or screenshots are checked in. Hemachandra still needs to provide the report JSON and approved hook/corrected PR screenshots.

**Visual idea**  
Two side-by-side editable report panels. Populate the hook side from contracts/hook.json. On the hook_fixed side show “ALLOW · score 0” with a clear “report JSON + screenshot pending” label. Do not invent report fields or screenshot evidence.

## Slide 5 — Results

**Message to remember**  
The project has current integration checks and separate controlled-fixture measurements; each has a clear scope.

**Proposed slide text**

> **Latest integration · Jeevan**
>
> 261 backend tests passed · 25 frontend tests passed  
> Successful npm and PyPI registry scans  
> Demo cases: clean · hook · review · hook_fixed
>
> **Controlled synthetic fixtures · Jyotir**
>
> 4/4 cases matched · identical AnalyzerResult JSON in 5/5 runs per case  
> Sanitization audit: zero leaks of absolute paths, raw source snippets, or raw lifecycle command strings
>
> | Case | Analyze median | End-to-end median |
> | --- | ---: | ---: |
> | clean · npm | 3.20 ms | 7.01 ms |
> | hook · npm | 3.68 ms | 7.10 ms |
> | review · PyPI | 7.53 ms | 15.11 ms |
> | hook_fixed · npm | 4.43 ms | 8.47 ms |
>
> Jyotir timings: five runs per case · Windows 11 10.0.26300-SP0 · Python 3.14.0 · 16 CPUs

**Speaker notes**  
Keep attribution clear. Jeevan’s latest verified integration result is 261 backend tests and 25 frontend tests passed, plus successful npm and PyPI registry scans; the four cases are clean, hook, review, and hook_fixed. Separately, Jyotir’s controlled synthetic fixture results include 4/4 cases matched, identical AnalyzerResult JSON across five repeated runs per case, and zero audited leaks of absolute paths, raw source snippets, and raw lifecycle command strings. The four timing rows are medians over five offline fixture runs per case in the listed environment. Do not bring in older test totals from earlier reports; their scope is not needed here.

**Evidence and sources**

- Jeevan’s latest verified results supplied for this pitch: 261 backend tests passed, 25 frontend tests passed, successful npm and PyPI registry scans, and four demo cases.
- Jyotir’s supplied controlled synthetic fixture results: 4/4 case match, repeatability, sanitization audit, and timings in the stated environment.
- Checked-in fixture contracts include clean, hook, and review: contracts/clean.json, contracts/hook.json, and contracts/review.json. The supplied latest results include hook_fixed, but its report JSON remains pending.
- No screenshot or report JSON is used as evidence for the npm/PyPI scan results because approved artifacts are not checked in.

**Visual idea**  
Two distinct cards: latest integration results from Jeevan and controlled-fixture measurements from Jyotir. Keep the timing table compact and label it offline synthetic fixture data. Do not use a chart suggesting general-world accuracy or performance.
## Slide 6 — What the results do not establish

**Message to remember**  
A controlled fixture result is evidence about these cases, not a safety guarantee for real packages.

**Proposed slide text**

> **Limits**
>
> - Four synthetic cases do not measure real-world recall or false-positive rate
> - Reachability is one hop; dynamic behavior may be unknown with partial coverage
> - No path found does not prove safety
> - Scores prioritize review; they do not estimate malware probability
> - Code is never executed or decoded; optional LLM narration is off by default

**Speaker notes**  
Make the boundary of the evidence explicit. The four synthetic cases do not estimate recall or false-positive rate on real packages. Reachability is one hop; dynamic behavior can remain unknown and coverage can be partial. A missing path is not proof that a package is safe. The score prioritizes what to review rather than estimating malware probability. The code is not executed or decoded, and optional LLM narration is disabled by default.

**Evidence and sources**

- Jyotir’s supplied analyzer notes for this pitch: four controlled synthetic cases; one-hop reachability; possible unknown behavior under partial coverage; no-path caveat; review-priority scores; no code execution or decoding; narration disabled by default.
- contracts/review.json demonstrates partial coverage and unknown reachability in a synthetic report.
- contracts/report.schema.json defines coverage, reachability, score, decision, and evidence fields. These fields describe a report; they do not establish real-world accuracy.

**Visual idea**  
A simple “what this evidence means / does not mean” panel with five short statements. Use amber for uncertainty. Keep it separate from the timing table so the caveats remain readable.

## Slide 7 — What ChainProof could add next

**Message to remember**  
The next proof point is real package artifacts and deeper tracing; the intended review impact still needs measurement.

**Proposed slide text**

> **Next: real artifacts and deeper tracing**
>
> - Test approved registry artifacts and record provenance
> - Compare published packages with reviewed source changes
> - Extend beyond one-hop reachability and measure unknown coverage
>
> **Intended impact:** bring package behavior changes and traceable reasons into PR review  
> **Pending demo inputs:** hook_fixed report JSON · hook and corrected-state screenshots  
> **Submission deadline:** 24 December 2026

**Speaker notes**  
Close with the next proof point: analyze approved registry artifacts with provenance, compare those artifacts with the reviewed source changes, and deepen tracing while measuring what remains unknown. The intended impact is to bring package behavior changes and traceable reasons into PR review; there is no measured reviewer-time or risk-reduction result yet. Hemachandra still needs to provide an approved hook_fixed report and screenshots of the hook and corrected states. These are proposed next steps, not results already achieved. The submission deadline is 24 December 2026.

**Evidence and sources**

- The current scan flow builds analysis from old and new snapshots in chainproof/services/scan.py; fixture package sources are in chainproof/services/demo_cases/.
- The one-hop and partial/unknown limits come from Jyotir’s supplied analyzer notes for this pitch.
- No hook_fixed report, demo screenshots, registry artifact samples, or provenance are present in the checked-in materials reviewed for this draft.
- The impact statement is a proposed outcome, not measured evidence. No reviewer-time, adoption, recall, false-positive, or risk-reduction measurement is supplied.

**Visual idea**  
A two-lane roadmap: Real artifacts and Deeper tracing. Add a small pending-input callout and the deadline. Do not show registry data or corrected demo output until those artifacts are provided.

## Coverage of the recommended areas

| Recommended area | Where it appears |
| --- | --- |
| Problem statement | Slide 1 shows a dependency version update adding an install hook in a synthetic fixture. |
| Proposed solution | Slide 3 shows old and new package inputs becoming evidence and a policy result. |
| Innovation | Slides 1 and 3 frame the package behavior delta plus evidence as the approach to validate. Competitor docs show overlap, so the draft makes no uniqueness claim. |
| Technology stack | Slide 3 names Python, FastAPI, Pydantic, the analyzer interface, and SQLite storage, all present in the repository. |
| Core features | Slides 2–4 cover reviewer questions, version comparison, report evidence, policy decisions, and the hook demo. |
| Feasibility | Slide 5 separates Jeevan’s latest integration verification from Jyotir’s controlled-fixture results and timings. |
| Potential impact | Slide 7 states the intended review-workflow outcome as a goal and identifies next evidence to gather. |

Seven slides are recommended for readability: the integration results, fixture timing table, and full limits list would crowd fewer slides. The additional slide gives the evidence boundary room without adding a new topic area.

## Evidence still needed

- Hemachandra: approved hook_fixed report JSON and screenshots for the hook and corrected PR states.
- Real registry artifact samples and provenance before making claims about published package behavior.
- Measurements of reviewer time, adoption, real-world recall, false-positive rate, or risk reduction before making impact or performance claims.
- Evidence for tracing beyond the current one-hop reachability limit and for behavior that can remain unknown under partial coverage.
## Suggested visual theme

Use a restrained navy background, white type, and one mint accent for evidence. Use amber only for uncertainty and coral only for a blocked decision. Keep diagrams and report cards editable. Put source URLs in presenter notes and show short source labels on slides where needed. Label synthetic fixtures wherever they appear; reserve dashed outlines for pending inputs.




