"""Persist store scan progress independently of the report being replaced."""

from datetime import datetime, timedelta, timezone

from postgrest.exceptions import APIError

LEASE_DURATION = timedelta(minutes=2)
INTERRUPTED = "The scan was interrupted. Please try again."


class ScanAttemptSchemaMissing(Exception):
    """The Supabase deployment has not applied the scan-attempt migration."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _lease_until(now: str) -> str:
    return (datetime.fromisoformat(now) + LEASE_DURATION).isoformat(timespec="microseconds")


def _read_status(row: dict) -> dict:
    if row["status"] == "running" and datetime.fromisoformat(
        row["lease_expires_at"]
    ) <= datetime.now(timezone.utc):
        return {**row, "status": "failed", "error": INTERRUPTED, "error_code": None}
    return row


class SqliteScanAttempts:
    def __init__(self, connect):
        self._connect = connect
        with connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS scan_attempts (
                    attempt_id TEXT PRIMARY KEY,
                    extension_id TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
                    lease_expires_at TEXT NOT NULL,
                    error TEXT,
                    error_code INTEGER
                );
                CREATE UNIQUE INDEX IF NOT EXISTS scan_attempts_running_extension
                    ON scan_attempts (extension_id) WHERE status = 'running';
            """)

    def get_running(self, extension_id: str) -> str | None:
        with self._connect() as conn:
            row = conn.execute(
                """SELECT attempt_id FROM scan_attempts
                   WHERE extension_id = ? AND status = 'running' AND lease_expires_at > ?""",
                (extension_id, _now()),
            ).fetchone()
        return row["attempt_id"] if row else None

    def claim(self, extension_id: str, attempt_id: str) -> str:
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = _now()
            conn.execute(
                """UPDATE scan_attempts SET status = 'failed', error = ?
                   WHERE extension_id = ? AND status = 'running' AND lease_expires_at <= ?""",
                (INTERRUPTED, extension_id, now),
            )
            row = conn.execute(
                "SELECT attempt_id FROM scan_attempts WHERE extension_id = ? AND status = 'running'",
                (extension_id,),
            ).fetchone()
            if row:
                return row["attempt_id"]
            conn.execute(
                """INSERT INTO scan_attempts (attempt_id, extension_id, status, lease_expires_at)
                   VALUES (?, ?, 'running', ?)""",
                (attempt_id, extension_id, _lease_until(now)),
            )
        return attempt_id

    def get(self, extension_id: str, attempt_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM scan_attempts WHERE extension_id = ? AND attempt_id = ?",
                (extension_id, attempt_id),
            ).fetchone()
        return _read_status(dict(row)) if row else None

    def renew(self, attempt_id: str) -> bool:
        with self._connect() as conn:
            now = _now()
            cursor = conn.execute(
                """UPDATE scan_attempts SET lease_expires_at = ?
                   WHERE attempt_id = ? AND status = 'running' AND lease_expires_at > ?""",
                (_lease_until(now), attempt_id, now),
            )
            return cursor.rowcount == 1

    def finish(self, attempt_id: str, failure: dict | None) -> None:
        with self._connect() as conn:
            conn.execute(
                """UPDATE scan_attempts SET status = :status, error = :error, error_code = :error_code
                   WHERE attempt_id = :attempt_id AND status = 'running' AND lease_expires_at > :now""",
                {**_outcome(failure), "attempt_id": attempt_id, "now": _now()},
            )


def _outcome(failure: dict | None) -> dict:
    return {
        "status": "completed" if failure is None else "failed",
        "error": failure.get("error") if failure else None,
        "error_code": failure.get("error_code") if failure else None,
    }


class SupabaseScanAttempts:
    def __init__(self, client):
        self._client = client

    def get_running(self, extension_id: str) -> str | None:
        rows = (
            self._client.table("scan_attempts")
            .select("attempt_id")
            .eq("extension_id", extension_id)
            .eq("status", "running")
            .gt("lease_expires_at", _now())
            .limit(1)
            .execute()
            .data
        )
        return rows[0]["attempt_id"] if rows else None

    def claim(self, extension_id: str, attempt_id: str) -> str:
        try:
            return (
                self._client.rpc(
                    "claim_scan_attempt",
                    {
                        "p_extension_id": extension_id,
                        "p_attempt_id": attempt_id,
                        "p_lease_seconds": int(LEASE_DURATION.total_seconds()),
                    },
                )
                .execute()
                .data
            )
        except APIError as exc:
            if exc.code in ("42P01", "PGRST202"):
                raise ScanAttemptSchemaMissing from exc
            raise

    def get(self, extension_id: str, attempt_id: str) -> dict | None:
        rows = (
            self._client.table("scan_attempts")
            .select("*")
            .eq("extension_id", extension_id)
            .eq("attempt_id", attempt_id)
            .limit(1)
            .execute()
            .data
        )
        return _read_status(rows[0]) if rows else None

    def renew(self, attempt_id: str) -> bool:
        now = _now()
        rows = (
            self._client.table("scan_attempts")
            .update({"lease_expires_at": _lease_until(now)})
            .eq("attempt_id", attempt_id)
            .eq("status", "running")
            .gt("lease_expires_at", now)
            .execute()
            .data
        )
        return bool(rows)

    def finish(self, attempt_id: str, failure: dict | None) -> None:
        (
            self._client.table("scan_attempts")
            .update(_outcome(failure))
            .eq("attempt_id", attempt_id)
            .eq("status", "running")
            .gt("lease_expires_at", _now())
            .execute()
        )
