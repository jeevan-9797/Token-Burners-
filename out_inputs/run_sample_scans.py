"""Run 3 live Docker application scans using out_inputs/sample-app.zip."""

import io
import json
import os
import sqlite3
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from fastapi.testclient import TestClient

from chainproof.main import create_app

TESTED_SHA = "a4fd4ff23992e9b3e118aec0d8144946f762d8e7"
MANIFESTS = frozenset({"package-lock.json", "package.json", "requirements.txt", "pyproject.toml"})
TARGETS = [
    ("npm", "is-number", "6.0.0", "7.0.0", {"decision": "ALLOW", "score": 0}),
    (
        "npm",
        "cross-spawn",
        "2.0.0",
        "3.0.0",
        {"decision": "WARN", "score": 65, "consumer_path": "src/build.js", "consumer_line": 4},
    ),
    ("npm", "dotenv", "16.0.0", "16.4.5", {"decision": "BLOCK", "score": 83}),
]


def prepare_upload_zip(raw_bytes: bytes) -> bytes:
    """Mirror web/src/lib/application.ts wrapper() by stripping one top-level folder."""
    with ZipFile(io.BytesIO(raw_bytes)) as src:
        file_entries = [
            info
            for info in src.infolist()
            if not info.is_dir()
            and not info.orig_filename.startswith("__MACOSX/")
            and not info.orig_filename.endswith(".DS_Store")
        ]
        names = [info.orig_filename.replace("\\", "/") for info in file_entries]
        prefix = ""
        if not any(name in MANIFESTS for name in names) and names:
            roots = {name.split("/", 1)[0] for name in names}
            if len(roots) == 1:
                only_root = next(iter(roots))
                if any(f"{only_root}/{manifest}" in names for manifest in MANIFESTS):
                    prefix = f"{only_root}/"
        if not prefix:
            return raw_bytes
        buf = io.BytesIO()
        with ZipFile(buf, "w", compression=ZIP_DEFLATED) as dst:
            for info in file_entries:
                rel_name = info.orig_filename.replace("\\", "/").removeprefix(prefix)
                if rel_name:
                    dst.writestr(rel_name, src.read(info))
        return buf.getvalue()


def main() -> int:
    out_dir = Path("out/app-aware-verify")
    reports_dir = out_dir / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    zip_path = Path("out_inputs/sample-app.zip")
    raw_zip_bytes = zip_path.read_bytes()
    upload_zip_bytes = prepare_upload_zip(raw_zip_bytes)

    db_env = os.environ.get("CHAINPROOF_REPORT_DB_PATH")
    assert db_env, "CHAINPROOF_REPORT_DB_PATH must be set"
    db_path = Path(db_env)

    rows = []
    with TestClient(create_app()) as client:
        for ecosystem, package, old_ver, new_ver, expected in TARGETS:
            resp = client.post(
                "/v1/application-scans/zip",
                params={"ecosystem": ecosystem, "package": package, "old": old_ver, "new": new_ver},
                content=upload_zip_bytes,
                headers={"Content-Type": "application/zip"},
            )
            assert resp.status_code == 201, (
                f"{package} {old_ver}->{new_ver} failed ({resp.status_code}): {resp.text}"
            )
            report = resp.json()
            scan_id = report["scan_id"]

            fetched_resp = client.get(f"/v1/scans/{scan_id}")
            assert fetched_resp.status_code == 200, (
                f"GET /v1/scans/{scan_id} failed: {fetched_resp.status_code}"
            )
            fetched = fetched_resp.json()
            assert fetched == report, f"Fetched report mismatch for {package}"

            (reports_dir / f"{package}.json").write_text(
                json.dumps(fetched, indent=2) + "\n", encoding="utf-8"
            )

            dep = fetched["dependencies"][0]
            app_reach = dep.get("application_reachability") or {}
            paths = app_reach.get("paths") or []
            actual_decision = fetched["decision"]
            actual_score = dep["score"]

            matched = (
                actual_decision == expected["decision"]
                and actual_score == expected["score"]
            )
            if "consumer_path" in expected:
                matched = matched and any(
                    (p.get("consumer") or {}).get("path") == expected["consumer_path"]
                    and (p.get("consumer") or {}).get("line") == expected["consumer_line"]
                    for p in paths
                )

            rows.append(
                {
                    "ecosystem": ecosystem,
                    "package": package,
                    "old": old_ver,
                    "new": new_ver,
                    "scan_id": scan_id,
                    "decision": actual_decision,
                    "score": actual_score,
                    "coverage": fetched.get("coverage") or dep.get("coverage"),
                    "reachability": dep.get("reachability"),
                    "factors": dep.get("factors"),
                    "application_reachability": app_reach,
                    "expected": expected,
                    "matches_expected": matched,
                }
            )

    assert db_path.is_file(), f"Missing SQLite DB at {db_path}"
    with sqlite3.connect(db_path) as conn:
        db_count = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
    assert db_count == len(TARGETS), f"Expected {len(TARGETS)} SQLite rows, found {db_count}"

    summary = {
        "tested_sha": TESTED_SHA,
        "sample_zip_bytes": len(raw_zip_bytes),
        "prepared_zip_bytes": len(upload_zip_bytes),
        "sqlite_row_count": db_count,
        "targets": rows,
        "all_matched": all(r["matches_expected"] for r in rows),
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("\n=== sample-app.zip Live Docker Scan Summary ===")
    print(
        f"{'Package':<12} | {'Versions':<16} | {'Actual':<11} | {'Expected':<11} | "
        f"{'App Status':<16} | {'Match':<5} | Scan ID"
    )
    print("-" * 115)
    for row in rows:
        actual_str = f"{row['decision']} ({row['score']})"
        exp_str = f"{row['expected']['decision']} ({row['expected']['score']})"
        app_status = (row["application_reachability"] or {}).get("status", "none")
        print(
            f"{row['package']:<12} | {row['old'] + '->' + row['new']:<16} | {actual_str:<11} | "
            f"{exp_str:<11} | {app_status:<16} | {str(row['matches_expected']):<5} | "
            f"{row['scan_id']}"
        )

    if not summary["all_matched"]:
        print("\nMismatch against expected decision/score/path; see summary.json.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())