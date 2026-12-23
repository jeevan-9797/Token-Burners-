import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.schemas.models import Decision, ScanReport
from chainproof.services.development import InMemoryReportStore
from chainproof.services.sqlite_store import SQLiteReportStore

ROOT = Path(__file__).resolve().parents[1]


def make_report(scan_id: str, *, decision: Decision = Decision.ALLOW) -> ScanReport:
    return ScanReport(
        schema_version="1.0",
        scan_id=scan_id,
        case_id="example",
        synthetic=False,
        decision=decision,
        dependencies=[],
    )


def make_phase_11_report(scan_id: str) -> ScanReport:
    report = json.loads((ROOT / "contracts/hook.json").read_text(encoding="utf-8"))
    report["scan_id"] = scan_id
    report["application_source"] = {"kind": "zip", "manifest": "app/package.json"}
    report["dependencies"][0]["application_reachability"] = {
        "status": "confirmed_static",
        "coverage": "complete",
        "limitations": ["bounded_static_analysis"],
        "paths": [
            {
                "kind": "call",
                "consumer": {"path": "src/index.js", "line": 12},
                "affected": {"path": "src/client.js", "line": 4},
                "affected_function": "fetch",
            }
        ],
    }
    return ScanReport.model_validate(report)


def test_schema_setup_is_idempotent_and_empty_history(tmp_path):
    database = tmp_path / "nested" / "reports.sqlite3"
    store = SQLiteReportStore(database)
    SQLiteReportStore(database)

    assert database.is_file()
    assert store.get("missing") is None
    assert store.list_recent() == []


def test_phase_11_report_persists_application_fields(tmp_path):
    store = SQLiteReportStore(tmp_path / "reports.sqlite3")
    report = make_phase_11_report("phase-11-sqlite")

    store.save(report)

    actual = store.get(report.scan_id)
    assert actual == report
    assert actual is not None
    assert actual.application_source == report.application_source
    reachability = actual.dependencies[0].application_reachability
    assert reachability is not None
    assert reachability.status == "confirmed_static"
    assert reachability.coverage.value == "complete"
    assert reachability.limitations == ["bounded_static_analysis"]
    assert [path.model_dump(mode="json") for path in reachability.paths] == [
        {
            "kind": "call",
            "consumer": {"path": "src/index.js", "line": 12},
            "affected": {"path": "src/client.js", "line": 4},
            "affected_function": "fetch",
        }
    ]


def test_get_reads_legacy_report_without_phase_11_fields(tmp_path):
    store = SQLiteReportStore(tmp_path / "reports.sqlite3")
    legacy = json.loads((ROOT / "contracts/hook.json").read_text(encoding="utf-8"))
    legacy["scan_id"] = "legacy-sqlite"
    expected = ScanReport.model_validate(legacy)
    assert "application_source" not in legacy
    assert "application_reachability" not in legacy["dependencies"][0]

    with sqlite3.connect(store.database) as connection:
        connection.execute(
            """INSERT INTO reports (scan_id, case_id, created_at, decision, report_json)
               VALUES (?, ?, ?, ?, ?)""",
            (
                legacy["scan_id"],
                legacy["case_id"],
                "2025-01-01T00:00:00.000000Z",
                legacy["decision"],
                json.dumps(legacy),
            ),
        )

    actual = store.get(legacy["scan_id"])
    assert actual == expected
    assert actual is not None
    assert actual.application_source is None
    assert actual.dependencies[0].application_reachability is None


def test_explicit_null_and_omitted_phase_11_fields_compare_equally():
    report = make_phase_11_report("phase-11-optional-fields")
    omitted = report.model_dump(mode="json", exclude_none=True)
    omitted.pop("application_source")
    omitted["dependencies"][0].pop("application_reachability")
    explicit = {
        **omitted,
        "application_source": None,
        "dependencies": [
            {**dependency, "application_reachability": None}
            for dependency in omitted["dependencies"]
        ],
    }

    parsed_omitted = ScanReport.model_validate(omitted)
    parsed_explicit = ScanReport.model_validate(explicit)
    assert parsed_omitted == parsed_explicit


def test_save_get_round_trip_has_only_contract_fields(tmp_path):
    store = SQLiteReportStore(tmp_path / "reports.sqlite3")
    report = make_report("scan-1")

    store.save(report)

    actual = store.get(report.scan_id)
    listed = store.list_recent()
    assert actual == report
    assert listed == [report]
    for stored in (actual, *listed):
        assert stored.model_dump(mode="json") == report.model_dump(mode="json")
        assert set(json.loads(stored.model_dump_json())) == {
            "schema_version",
            "scan_id",
            "case_id",
            "synthetic",
            "decision",
            "dependencies",
        }


def test_save_rejects_malformed_report(tmp_path):
    store = SQLiteReportStore(tmp_path / "reports.sqlite3")
    malformed = {
        "schema_version": "1.0",
        "scan_id": "scan-1",
        "case_id": "example",
        "synthetic": False,
        "decision": "UNKNOWN",
        "dependencies": [],
        "created_at": "not-a-contract-field",
    }

    with pytest.raises(ValidationError):
        store.save(malformed)  # type: ignore[arg-type]

    assert store.list_recent() == []


def test_save_revalidates_mutated_scan_report_instance(tmp_path):
    store = SQLiteReportStore(tmp_path / "reports.sqlite3")
    malformed = make_report("scan-1")
    malformed.decision = "UNKNOWN"

    with pytest.raises(ValidationError):
        store.save(malformed)

    assert store.list_recent() == []


def test_injected_store_overrides_configured_database(tmp_path):
    database = tmp_path / "reports.sqlite3"
    injected_store = InMemoryReportStore()
    app = create_app(
        Settings(environment="test", scan_mode="real", report_db_path=database),
        store=injected_store,
    )

    assert app.state.scan_service.store is injected_store
    assert not database.exists()


def test_duplicate_id_preserves_original_report_and_save_time(tmp_path):
    database = tmp_path / "reports.sqlite3"
    store = SQLiteReportStore(database)
    original = make_report("scan-1", decision=Decision.ALLOW)
    replacement = original.model_copy(update={"decision": Decision.BLOCK, "synthetic": True})
    store.save(original)
    with sqlite3.connect(database) as connection:
        first_saved_at = connection.execute(
            "SELECT created_at FROM reports WHERE scan_id = ?", (original.scan_id,)
        ).fetchone()[0]

    with pytest.raises(sqlite3.IntegrityError):
        store.save(replacement)

    with sqlite3.connect(database) as connection:
        saved_at = connection.execute(
            "SELECT created_at FROM reports WHERE scan_id = ?", (original.scan_id,)
        ).fetchone()[0]
    assert first_saved_at.endswith("Z")
    assert saved_at == first_saved_at
    assert store.get(original.scan_id) == original


def test_list_recent_orders_by_utc_creation_time_then_scan_id(tmp_path):
    database = tmp_path / "reports.sqlite3"
    store = SQLiteReportStore(database)
    for scan_id in ("older", "same-a", "same-z", "newer"):
        store.save(make_report(scan_id))
    timestamps = {
        "older": "2025-01-01T00:00:00.000000Z",
        "same-a": "2025-01-02T00:00:00.000000Z",
        "same-z": "2025-01-02T00:00:00.000000Z",
        "newer": "2025-01-03T00:00:00.000000Z",
    }
    with sqlite3.connect(database) as connection:
        connection.executemany(
            "UPDATE reports SET created_at = ? WHERE scan_id = ?",
            [(created_at, scan_id) for scan_id, created_at in timestamps.items()],
        )

    assert [report.scan_id for report in store.list_recent(3)] == [
        "newer",
        "same-z",
        "same-a",
    ]


def test_store_persists_across_instances(tmp_path):
    database = tmp_path / "reports.sqlite3"
    report = make_report("scan-1")
    SQLiteReportStore(database).save(report)

    assert SQLiteReportStore(database).get(report.scan_id) == report


def test_failed_write_rolls_back_without_partial_report(tmp_path):
    database = tmp_path / "reports.sqlite3"
    store = SQLiteReportStore(database)
    store.save(make_report("kept"))
    with sqlite3.connect(database) as connection:
        connection.execute(
            """
            CREATE TRIGGER reject_blocked_report
            BEFORE INSERT ON reports
            WHEN NEW.scan_id = 'blocked'
            BEGIN
                SELECT RAISE(ABORT, 'forced write failure');
            END;
            """
        )

    with pytest.raises(sqlite3.IntegrityError, match="forced write failure"):
        store.save(make_report("blocked"))

    assert store.get("blocked") is None
    assert store.get("kept") == make_report("kept")


def test_create_app_uses_configured_durable_store(tmp_path):
    database = tmp_path / "reports.sqlite3"
    app = create_app(Settings(environment="test", scan_mode="real", report_db_path=database))

    with TestClient(app) as client:
        assert client.get("/v1/scans").status_code == 200
        assert client.get("/v1/scans").json() == []

    assert database.is_file()
