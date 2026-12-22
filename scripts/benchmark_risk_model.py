"""Evaluate analyst-labelled snapshots with the production static analyzer and policy."""

import argparse
import json
from collections import Counter
from hashlib import sha256
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory
from time import perf_counter

from chainproof.analyzer import ChainProofAnalyzer
from chainproof.policy import WEIGHTS, build_dependency_report, evaluate_risk
from chainproof.schemas.models import DependencyChange
from chainproof.services.interfaces import AnalysisMetadata, ApplicationContext, ArtifactPair

DATASET = Path(__file__).resolve().parents[1] / "benchmarks" / "risk_cases.json"
METADATA = {"repository": "fixture/origin", "maintainers": ["maintainer-a"]}
OBSERVATIONS = {
    "new network call": "network",
    "new environment access": "environment",
    "new credential path read": "credential",
    "new process launch": "process",
    "new encoded literal": "obfuscation",
    "new encoded payload with dynamic evaluation": "obfuscation",
}


def write_tree(root: Path, files: dict[str, str]) -> None:
    root.mkdir()
    for name, content in files.items():
        path = root / name
        if root.resolve() not in path.resolve().parents:
            raise ValueError(f"Dataset path escapes its snapshot: {name}")
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(content, encoding="utf-8")


def metrics(labels: list[tuple[bool, bool]]) -> dict:
    tp = sum(expected and detected for expected, detected in labels)
    fp = sum(not expected and detected for expected, detected in labels)
    tn = sum(not expected and not detected for expected, detected in labels)
    fn = sum(expected and not detected for expected, detected in labels)

    def ratio(numerator: int, denominator: int) -> float | None:
        return round(numerator / denominator, 6) if denominator else None

    return {
        "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "positive_labels": tp + fn,
        "negative_labels": tn + fp,
        "precision": ratio(tp, tp + fp),
        "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": ratio(fp, fp + tn),
        "false_negative_rate": ratio(fn, tp + fn),
    }


def sensitivity(observed: list[dict]) -> dict:
    results = {}
    for factor, weight in WEIGHTS:
        directions = {}
        for step in (-20, 20):
            score_changes = []
            transitions = Counter()
            for row in observed:
                factors = row["report"].factors
                changed = max(0, min(100, getattr(factors, factor) + step))
                assessment = evaluate_risk(
                    factors.model_copy(update={factor: changed}),
                    capabilities=row["analyzer_capabilities"],
                    coverage=row["report"].coverage,
                )
                score_changes.append(assessment.score - row["report"].score)
                if assessment.decision != row["report"].decision:
                    transitions[f"{row['report'].decision}->{assessment.decision}"] += 1
            directions[str(step)] = {
                "average_score_delta": round(mean(score_changes), 3),
                "decision_transitions": dict(sorted(transitions.items())),
            }
        results[factor] = {"weight_percent": weight, "perturbations": directions}
    return results


def run_benchmark() -> dict:
    raw_dataset = DATASET.read_text(encoding="utf-8").encode()
    dataset = json.loads(raw_dataset)
    cases = dataset.pop("cases")
    analyzer = ChainProofAnalyzer()
    observed = []
    durations = []
    with TemporaryDirectory(prefix="chainproof-bench-") as directory:
        for case in cases:
            root = Path(directory) / case["id"]
            root.mkdir()
            package = "bench-pkg"
            ecosystem = case["ecosystem"]
            change = DependencyChange(
                ecosystem=ecosystem,
                package=package,
                package_id=f"{ecosystem}:{package}",
                change="upgrade",
                old="1.0.0",
                new="1.0.1",
            )
            for snapshot, version in (("base", change.old), ("head", change.new)):
                if ecosystem == "npm":
                    manifest_name = "package.json"
                    manifest = json.dumps(
                        {
                            "name": package,
                            "version": version,
                            "main": "index.js",
                            "scripts": case.get(f"{snapshot}_scripts", {}),
                        },
                        indent=2,
                    )
                else:
                    manifest_name = "pyproject.toml"
                    manifest = f'[project]\nname = "{package}"\nversion = "{version}"\n'
                files = {manifest_name: manifest, **case[snapshot]}
                write_tree(root / snapshot, files)
            app_root = None
            if "app" in case:
                app_root = root / "app"
                write_tree(app_root, case["app"])
            started = perf_counter()
            analysis = analyzer.analyze(
                ArtifactPair(change, root / "base", root / "head"),
                ApplicationContext(app_root),
                AnalysisMetadata(
                    old=case.get("base_meta", METADATA),
                    new=case.get("head_meta", METADATA),
                ),
            )
            report = build_dependency_report(change, analysis)
            durations.append((perf_counter() - started) * 1000)
            detected = {
                category
                for item in analysis.evidence
                if (category := OBSERVATIONS.get(item.message.split(" via ", 1)[0]))
            }
            if {"NEW_HOOK", "MODIFIED_HOOK"}.intersection(analysis.new_capabilities):
                detected.add("hook")
            observed.append(
                {
                    "id": case["id"],
                    "category": case["category"],
                    "ecosystem": ecosystem,
                    "expected_capabilities": sorted(case["expected_capabilities"]),
                    "observed_capabilities": sorted(detected),
                    "expected_review": case["expected_review"],
                    "observed_review": report.decision != "ALLOW",
                    "expected_reachability": case.get("expected_reachability"),
                    "expected_coverage": case.get("expected_coverage"),
                    "analyzer_capabilities": analysis.new_capabilities,
                    "report": report,
                }
            )
    counts = Counter(row["report"].coverage.value for row in observed)
    expected_signals = sum(len(row["expected_capabilities"]) for row in observed)
    detected_signals = sum(
        len(set(row["expected_capabilities"]).intersection(row["observed_capabilities"]))
        for row in observed
    )
    return {
        "dataset": {
            **dataset,
            "sha256": sha256(raw_dataset).hexdigest(),
            "sample_count": len(cases),
        },
        "capability_detection": metrics(
            [
                (bool(row["expected_capabilities"]), bool(row["observed_capabilities"]))
                for row in observed
            ]
        ),
        "policy_review": metrics(
            [(row["expected_review"], row["observed_review"]) for row in observed]
        ),
        "detection_coverage": {
            "expected_signals": expected_signals,
            "detected_expected_signals": detected_signals,
            "signal_fraction": round(detected_signals / expected_signals, 6),
            "analysis_coverage_counts": dict(counts),
            "strata_counts": dict(sorted(Counter(row["category"] for row in observed).items())),
        },
        "timing": {"average_scan_ms": round(mean(durations), 3), "sample_count": len(durations)},
        "weight_sensitivity": sensitivity(observed),
        "cases": [{**row, "report": row["report"].model_dump(mode="json")} for row in observed],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    output = json.dumps(run_benchmark(), indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8", newline="\n")
    else:
        print(output, end="")
