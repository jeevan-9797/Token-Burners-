"""Durable SQLite-backed report storage."""

import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from chainproof.schemas.models import ScanReport

SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    scan_id TEXT PRIMARY KEY NOT NULL,
    case_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decision TEXT NOT NULL,
    report_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS reports_recent_idx
    ON reports (created_at DESC, scan_id DESC);
"""


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


class SQLiteReportStore:
    """Thread-safe report store backed by one SQLite connection per operation."""

    def __init__(self, database: str | Path, *, timeout: float = 30) -> None:
        self.database = Path(database)
        self.timeout = timeout
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as connection:
            connection.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.database, timeout=self.timeout)

    def save(self, report: ScanReport) -> None:
        report_data = (
            report.model_dump(mode="json", warnings=False)
            if isinstance(report, ScanReport)
            else report
        )
        validated = ScanReport.model_validate(report_data)
        report_json = json.dumps(validated.model_dump(mode="json"), separators=(",", ":"))
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO reports (scan_id, case_id, created_at, decision, report_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(scan_id) DO UPDATE SET
                    case_id = excluded.case_id,
                    decision = excluded.decision,
                    report_json = excluded.report_json
                """,
                (
                    validated.scan_id,
                    validated.case_id,
                    _utc_now(),
                    validated.decision.value,
                    report_json,
                ),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get(self, id: str) -> ScanReport | None:
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT report_json FROM reports WHERE scan_id = ?", (id,)
            ).fetchone()
        return ScanReport.model_validate_json(row[0]) if row is not None else None

    def list_recent(self, limit: int = 20) -> list[ScanReport]:
        if limit < 0:
            raise ValueError("limit must be non-negative")
        with closing(self._connect()) as connection:
            rows = connection.execute(
                """
                SELECT report_json
                FROM reports
                ORDER BY created_at DESC, scan_id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [ScanReport.model_validate_json(row[0]) for row in rows]