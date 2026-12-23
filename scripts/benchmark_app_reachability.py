"""Evaluate labelled application-reachability cases across npm and PyPI."""

import argparse
import json
import math
from collections import Counter
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from jsonschema import Draft202012Validator

from chainproof.analyzer import ChainProofAnalyzer
from chainproof.policy import Capability, build_dependency_report
from chainproof.schemas.models import DependencyChange
from chainproof.services.interfaces import AnalysisMetadata, ApplicationContext, ArtifactPair
from chainproof.services.scan import ScanService

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "benchmarks" / "app_reachability_cases.json"
ANALYZER_SCHEMA = json.loads(
    (ROOT / "contracts" / "analyzer.schema.json").read_text(encoding="utf-8")
)
SCHEMA_VALIDATOR = Draft202012Validator(ANALYZER_SCHEMA)
METADATA = {"repository": "fixture/origin", "maintainers": ["maintainer-a"]}


def write_tree(root: Path, files: dict[str, str]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        path = root / name
        if root.resolve() not in path.resolve().parents:
            raise ValueError(f"Dataset path escapes its snapshot: {name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, max(0, math.ceil(pct * len(sorted_values)) - 1))
    return round(sorted_values[idx], 3)


def run_benchmark() -> dict:
    raw_dataset = DATASET.read_text(encoding="utf-8").encode("utf-8")
    dataset = json.loads(raw_dataset)
    cases = dataset.pop("cases")
    analyzer = ChainProofAnalyzer()
    rows = []
    durations: list[float] = []

    with TemporaryDirectory(prefix="chainproof-app-reach-bench-") as directory:
        for case in cases:
            root = Path(directory) / case["id"]
            root.mkdir()
            ecosystem = case["ecosystem"]
            package = case["package"]
            change = DependencyChange(
                ecosystem=ecosystem,
                package=package,
                package_id=f"{ecosystem}:{package}",
                change="upgrade",
                old="1.0.0",
                new="1.1.0",
            )
            base_root = root / "base"
            head_root = root / "head"
            app_root = root / "app"
            write_tree(base_root, {"metadata.json": json.dumps(METADATA), **case["base"]})
            write_tree(head_root, {"metadata.json": json.dumps(METADATA), **case["head"]})
            write_tree(app_root, case["app"])

            started = perf_counter()
            analysis = analyzer.analyze(
                ArtifactPair(change, base_root, head_root),
                ApplicationContext(root=app_root, report_reachability=True),
                AnalysisMetadata(old=METADATA, new=METADATA),
            )
            elapsed_ms = (perf_counter() - started) * 1000
            durations.append(elapsed_ms)

            SCHEMA_VALIDATOR.validate(analysis.model_dump(mode="json"))
            ScanService._validate_application_analysis(analysis, app_root)
            report = build_dependency_report(change, analysis)

            app_reach = analysis.application_reachability
            assert app_reach is not None
            status_exact = app_reach.status == case["expected_status"]
            coverage_exact = app_reach.coverage.value == case["expected_coverage"]
            r_exact = analysis.factors is not None and analysis.factors.R == case["expected_r"]

            path_exact: bool | None = None
            if "expected_path" in case:
                ep = case["expected_path"]
                path_exact = any(
                    p.consumer.path == ep["consumer_path"]
                    and p.consumer.line == ep["consumer_line"]
                    and p.affected.path == ep["affected_path"]
                    and p.affected.line == ep["affected_line"]
                    and p.affected_function == ep["affected_function"]
                    for p in app_reach.paths
                )

            diag_exact: bool | None = None
            if "expected_diagnostic_prefix" in case:
                prefix = case["expected_diagnostic_prefix"]
                diag_exact = any(item.message.startswith(prefix) for item in analysis.evidence)

            hook_preserved: bool | None = None
            if case.get("expected_hook"):
                hook_preserved = Capability.NEW_HOOK in analysis.new_capabilities and (
                    analysis.factors is not None and analysis.factors.C == 100
                )

            rows.append(
                {
                    "id": case["id"],
                    "ecosystem": ecosystem,
                    "exposure_class": case["exposure_class"],
                    "expected_status": case["expected_status"],
                    "observed_status": app_reach.status,
                    "status_exact": status_exact,
                    "expected_coverage": case["expected_coverage"],
                    "observed_coverage": app_reach.coverage.value,
                    "coverage_exact": coverage_exact,
                    "expected_r": case["expected_r"],
                    "observed_r": analysis.factors.R if analysis.factors else None,
                    "r_exact": r_exact,
                    "path_exact": path_exact,
                    "diagnostic_exact": diag_exact,
                    "hook_preserved": hook_preserved,
                    "decision": report.decision.value,
                    "score": report.score,
                    "path_count": len(app_reach.paths),
                }
            )

    sorted_durations = sorted(durations)
    path_rows = [r for r in rows if r["path_exact"] is not None]
    diag_rows = [r for r in rows if r["diagnostic_exact"] is not None]
    hook_rows = [r for r in rows if r["hook_preserved"] is not None]
    total = len(rows)

    return {
        "dataset": {
            **dataset,
            "sha256": sha256(raw_dataset).hexdigest(),
            "sample_count": total,
        },
        "summary": {
            "total_cases": total,
            "status_accuracy": round(sum(r["status_exact"] for r in rows) / total, 6),
            "coverage_accuracy": round(sum(r["coverage_exact"] for r in rows) / total, 6),
            "r_factor_accuracy": round(sum(r["r_exact"] for r in rows) / total, 6),
            "call_path_exactness": round(
                sum(bool(r["path_exact"]) for r in path_rows) / len(path_rows), 6
            ),
            "diagnostic_accuracy": round(
                sum(bool(r["diagnostic_exact"]) for r in diag_rows) / len(diag_rows), 6
            ),
            "install_hook_preservation": round(
                sum(bool(r["hook_preserved"]) for r in hook_rows) / len(hook_rows), 6
            ),
            "status_counts": dict(sorted(Counter(r["observed_status"] for r in rows).items())),
            "ecosystem_counts": dict(sorted(Counter(r["ecosystem"] for r in rows).items())),
        },
        "timing": {
            "median_scan_ms": _percentile(sorted_durations, 0.50),
            "p95_scan_ms": _percentile(sorted_durations, 0.95),
            "sample_count": len(sorted_durations),
        },
        "cases": rows,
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
