# Risk model validation

ChainProof's score is a 0–100 review priority computed as `0.35C + 0.25P + 0.20R + 0.10O + 0.10E`, rounded half up. The existing thresholds are 40 for WARN and 70 for BLOCK. Policy floors can require WARN for specific capabilities, combined environment and network access, or incomplete analysis. The score is independent of CVSS and has no probability calibration.

## Evaluation

The [labelled cases](../benchmarks/risk_cases.json) contain 32 analyst-authored npm and PyPI snapshot comparisons. Labels were set from the source changes and review intent before measuring the analyzer. The script runs the production static analyzer and policy over each explicit case. Snapshot files and consumer calls are parsed as text. Benchmark code performs no package installation, import or execution.

Capability detection measures whether any labelled behavior appeared. Its positive classes cover lifecycle hooks, network and environment access, credential-path references, process indicators and encoded payload indicators. Provenance-only and coverage-only cases can require review without adding a behavior label. Policy evaluation measures whether WARN or BLOCK matched the independently assigned requirement for human review.

| Metric | Capability detection | Policy review |
| --- | ---: | ---: |
| Positive / negative labels | 16 / 16 | 18 / 14 |
| True positives / false positives | 15 / 0 | 15 / 0 |
| True negatives / false negatives | 16 / 1 | 14 / 3 |
| Precision | 100% | 100% |
| Recall | 93.75% | 83.33% |
| F1 | 96.77% | 90.91% |
| False-positive rate | 0% | 0% |
| False-negative rate | 6.25% | 16.67% |

Detection covered 16 of 17 expected capability labels across cases (94.12%). The analyzer reported complete coverage for 23 comparisons and partial coverage for nine. The committed [machine-readable run](../benchmarks/risk_model_results.json) averaged 54.95 ms per comparison on this Windows workstation. It includes local analysis and policy, with snapshot preparation, registry acquisition, Docker startup and persistence excluded.

The analyzer missed the labelled PyPI build-time side effect in `pypi-build-script`. The policy also allowed two observable provenance-only changes marked for review by the benchmark at scores 15 and 25. The benchmark preserves all three misses.

Public advisories provide separate historical context. The `event-stream` and `flatmap-stream` incident shows how risk can enter through a dependency under particular downstream conditions. The `ua-parser-js` incident shows the impact of malicious releases and install-time behavior. Their artifacts were neither downloaded nor executed for this evaluation. Neither contributes a row to the measured dataset. [event-stream advisory](https://github.com/advisories/GHSA-mh6f-8j2x-4483) · [ua-parser-js advisory](https://github.com/advisories/GHSA-pjwm-rvh2-c87w)

## Sensitivity

The benchmark independently adds or subtracts 20 points from each recorded factor, clamps to 0–100 and reruns the original policy with the same evidence-derived capability and coverage flags. The next table gives each direction's mean score change and any observed decision transitions.

| Factor | Weight | Mean change at −20 / +20 | Transitions at +20 |
| --- | ---: | ---: | --- |
| Capability | 35% | −2.844 / +5.688 | 2 ALLOW → WARN |
| Provenance | 25% | −0.312 / +5.000 | 2 WARN → BLOCK |
| Reachability | 20% | −1.000 / +3.000 | 0 |
| Obfuscation | 10% | −0.125 / +2.000 | 0 |
| Exposure | 10% | −1.062 / +0.938 | 0 |

No decrease in this sample changed a decision. Clamping, rounding and policy floors affect the result. The small synthetic set contains related source patterns across ecosystems and has no representative operational base rate or held-out split. It cannot establish real-world malware accuracy or justify fitting new weights. Live weights and thresholds remain at the baseline.

## Reproduce

```powershell
uv sync --locked --python 3.11
uv run --locked python scripts/benchmark_risk_model.py
uv run --locked python scripts/benchmark_risk_model.py --output benchmarks/risk_model_results.json
```

The regression test compares per-case predictions and summary values to the committed result, excluding machine-dependent timing.
