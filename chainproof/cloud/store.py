"""PostgreSQL persistence and cross-instance scan admission for the cloud API."""

import logging
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from uuid import UUID, uuid4

from psycopg import Connection, connect
from psycopg.types.json import Jsonb

from chainproof.schemas.models import ScanReport
from chainproof.services.scan import ScanError

logger = logging.getLogger(__name__)
current_owner: ContextVar[UUID | None] = ContextVar("chainproof_owner", default=None)
SUPABASE_ROOT_CA = Path(__file__).with_name("supabase-root-ca.pem")


class PostgresReportStore:
    def __init__(self, dsn: str, *, sslmode: str = "verify-full"):
        self.dsn = dsn
        self.sslmode = sslmode

    @contextmanager
    def _connection(self) -> Iterator[tuple[Connection, UUID]]:
        owner = current_owner.get()
        if owner is None:
            raise ScanError("AUTH_REQUIRED", "An authenticated session is required.")
        with connect(
            self.dsn,
            connect_timeout=5,
            sslmode=self.sslmode,
            sslrootcert=str(SUPABASE_ROOT_CA) if self.sslmode == "verify-full" else None,
            prepare_threshold=None,
        ) as connection:
            connection.execute("set local statement_timeout = '5s'")
            connection.execute("set local lock_timeout = '2s'")
            connection.execute("set local role chainproof_writer")
            connection.execute("select set_config('chainproof.owner', %s, true)", (str(owner),))
            yield connection, owner

    def save(self, report: ScanReport) -> None:
        with self._connection() as (connection, owner):
            connection.execute(
                "insert into chainproof.reports (scan_id, owner_id, report) values (%s, %s, %s)",
                (UUID(report.scan_id), owner, Jsonb(report.model_dump(mode="json"))),
            )

    def get(self, id: str) -> ScanReport | None:
        try:
            scan_id = UUID(id)
        except ValueError:
            return None
        with self._connection() as (connection, owner):
            row = connection.execute(
                """select report from chainproof.reports
                   where scan_id = %s and owner_id = %s
                   and created_at > now() - interval '30 days'""",
                (scan_id, owner),
            ).fetchone()
        return ScanReport.model_validate(row[0]) if row else None

    def list_recent(self, limit: int = 20) -> list[ScanReport]:
        with self._connection() as (connection, owner):
            rows = connection.execute(
                """select report from chainproof.reports
                   where owner_id = %s and created_at > now() - interval '30 days'
                   order by created_at desc, scan_id desc limit %s""",
                (owner, limit),
            ).fetchall()
        return [ScanReport.model_validate(row[0]) for row in rows]

    @contextmanager
    def reserve_scan(self) -> Iterator[None]:
        lease = uuid4()
        try:
            with self._connection() as (connection, _):
                row = connection.execute("select chainproof.reserve_scan(%s)", (lease,)).fetchone()
        except Exception:
            raise ScanError(
                "STORE_UNAVAILABLE", "The scan admission service is unavailable."
            ) from None
        if not row or not row[0]:
            raise ScanError("SCAN_QUOTA", "The scan quota is exhausted. Try again later.")
        try:
            yield
        finally:
            try:
                with self._connection() as (connection, _):
                    connection.execute("select chainproof.finish_scan(%s)", (lease,))
            except Exception:
                logger.warning("scan_lease_release_unconfirmed")
