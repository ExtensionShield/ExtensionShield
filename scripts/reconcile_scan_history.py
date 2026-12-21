#!/usr/bin/env python3
"""Count the history records the scans of a time window should have left, and the ones they did.

Read-only. Prints counts only: no id, no user and no report.

Every scan that ends is owed one history record (`scan_records`), and each kind
of scan has its own list of what is owed:

Store scans: `scan_attempts`. A store scan claims an attempt before it starts,
and its history record takes the attempt's id as its scan id. An attempt is in
the window when its lease ended in it (`lease_expires_at`, from `--from` up to
`--to`). Each attempt in the window is counted once, as one of:

- `in_flight`: still running, its lease not yet ended. Owed nothing yet.
- `interrupted`: its lease ended while it was running, or it failed with the
  interrupted message. Owed no record; `interrupted_recorded` counts those that
  have one.
- `expected`: every other attempt, completed or failed. Owed one record.

Uploads: `scan_results` rows whose extension id is not a store id (an upload
is given its own id when it arrives) and whose status is completed or failed.
Each upload is scanned once, so each row is owed one history record with that
extension id. An upload is in the window when its row's scan time is
(`timestamp` here, `scanned_at` on Supabase).

For each kind, by the status it ended with:

- `recorded`: owed a record, and has one.
- `missing`: owed a record, and has none.
- `duplicate` (uploads): more than one record.
- `incomplete`: has a record whose status is not the one the scan ended with,
  or, for a completed scan, a record without a verdict or a decision version.
  This reads the record's own columns.
- `evidence` (here only, not on Supabase): of the completed scans' records,
  those whose stored result holds an evidence record (`present`) and those whose
  evidence record is whole (`whole`, as `governance.evidence_record.problems`
  checks it). This reads the stored result.

The schema itself rules out two history records for one store scan (the scan id
is the history table's primary key), two running attempts for one extension (a
unique index) and two report rows for one extension id (a unique key), so none
of these is counted.

Run during or after a window, against a local database (`DATABASE_PATH`):

    python scripts/reconcile_scan_history.py --from 2026-12-22T00:00:00Z \\
        --to 2026-12-23T00:00:00Z [path/to/database.db]

Exit status is 1 when anything is missing, duplicated or incomplete, or when a
completed scan's record holds no whole evidence record. SQLite only; for
Supabase use scripts/sql/2026-12-history-reconcile.sql, which counts the same
without reading a stored result.
"""

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from extension_shield.api.scan_attempts import INTERRUPTED
from extension_shield.governance import evidence_record

# The same counts as the query in scripts/sql/2026-12-history-reconcile.sql.
COUNTS = """
WITH attempts AS (
    SELECT a.attempt_id,
           a.status,
           CASE
               WHEN a.status = 'running' AND julianday(a.lease_expires_at) > julianday(:now)
                   THEN 'in_flight'
               WHEN a.status = 'running' OR (a.status = 'failed' AND a.error = :interrupted)
                   THEN 'interrupted'
               ELSE 'expected'
           END AS class
    FROM scan_attempts a
    WHERE julianday(a.lease_expires_at) >= julianday(:starts)
      AND julianday(a.lease_expires_at) < julianday(:ends)
),
store AS (
    SELECT t.class,
           t.status,
           r.scan_id IS NOT NULL AS recorded,
           r.scan_id IS NOT NULL AND r.status IS NOT t.status AS status_differs,
           r.scan_id IS NOT NULL AND t.status = 'completed' AND r.verdict IS NULL
               AS no_verdict,
           r.scan_id IS NOT NULL AND t.status = 'completed' AND r.decision_version IS NULL
               AS no_decision_version
    FROM attempts t
    LEFT JOIN scan_records r ON r.scan_id = t.attempt_id
),
uploads AS (
    SELECT u.status,
           count(r.scan_id) AS records,
           max(r.scan_id IS NOT NULL AND r.status IS NOT u.status) AS status_differs,
           max(r.scan_id IS NOT NULL AND u.status = 'completed' AND r.verdict IS NULL)
               AS no_verdict,
           max(r.scan_id IS NOT NULL AND u.status = 'completed' AND r.decision_version IS NULL)
               AS no_decision_version
    FROM scan_results u
    LEFT JOIN scan_records r ON r.extension_id = u.extension_id
    WHERE julianday(u.timestamp) >= julianday(:starts)
      AND julianday(u.timestamp) < julianday(:ends)
      AND NOT (u.extension_id GLOB :store_id)
      AND u.status IN ('completed', 'failed')
    GROUP BY u.extension_id, u.status
)
SELECT
    (SELECT count(*) FROM store) AS store_attempts,
    (SELECT count(*) FROM store WHERE class = 'in_flight') AS store_in_flight,
    (SELECT count(*) FROM store WHERE class = 'interrupted') AS store_interrupted,
    (SELECT count(*) FROM store WHERE class = 'interrupted' AND recorded)
        AS store_interrupted_recorded,
    (SELECT count(*) FROM store WHERE class = 'expected' AND status = 'completed')
        AS store_expected_completed,
    (SELECT count(*) FROM store WHERE class = 'expected' AND status = 'failed')
        AS store_expected_failed,
    (SELECT count(*) FROM store WHERE class = 'expected' AND status = 'completed' AND recorded)
        AS store_recorded_completed,
    (SELECT count(*) FROM store WHERE class = 'expected' AND status = 'failed' AND recorded)
        AS store_recorded_failed,
    (SELECT count(*) FROM store
        WHERE class = 'expected' AND status = 'completed' AND NOT recorded)
        AS store_missing_completed,
    (SELECT count(*) FROM store WHERE class = 'expected' AND status = 'failed' AND NOT recorded)
        AS store_missing_failed,
    (SELECT count(*) FROM store
        WHERE class = 'expected' AND (status_differs OR no_verdict OR no_decision_version))
        AS store_incomplete_total,
    (SELECT count(*) FROM store WHERE class = 'expected' AND status_differs)
        AS store_incomplete_status_differs,
    (SELECT count(*) FROM store WHERE class = 'expected' AND no_verdict)
        AS store_incomplete_no_verdict,
    (SELECT count(*) FROM store WHERE class = 'expected' AND no_decision_version)
        AS store_incomplete_no_decision_version,
    (SELECT count(*) FROM uploads WHERE status = 'completed') AS uploads_expected_completed,
    (SELECT count(*) FROM uploads WHERE status = 'failed') AS uploads_expected_failed,
    (SELECT count(*) FROM uploads WHERE status = 'completed' AND records > 0)
        AS uploads_recorded_completed,
    (SELECT count(*) FROM uploads WHERE status = 'failed' AND records > 0)
        AS uploads_recorded_failed,
    (SELECT count(*) FROM uploads WHERE status = 'completed' AND records = 0)
        AS uploads_missing_completed,
    (SELECT count(*) FROM uploads WHERE status = 'failed' AND records = 0)
        AS uploads_missing_failed,
    (SELECT count(*) FROM uploads WHERE records > 1) AS uploads_duplicate,
    (SELECT count(*) FROM uploads WHERE status_differs OR no_verdict OR no_decision_version)
        AS uploads_incomplete_total,
    (SELECT count(*) FROM uploads WHERE status_differs) AS uploads_incomplete_status_differs,
    (SELECT count(*) FROM uploads WHERE no_verdict) AS uploads_incomplete_no_verdict,
    (SELECT count(*) FROM uploads WHERE no_decision_version)
        AS uploads_incomplete_no_decision_version
"""

# The stored results of the completed scans' records, for the evidence check.
COMPLETED_RESULTS = """
SELECT r.result
FROM scan_attempts a
JOIN scan_records r ON r.scan_id = a.attempt_id
WHERE a.status = 'completed'
  AND julianday(a.lease_expires_at) >= julianday(:starts)
  AND julianday(a.lease_expires_at) < julianday(:ends)
UNION ALL
SELECT r.result
FROM scan_results u
JOIN scan_records r ON r.extension_id = u.extension_id
WHERE julianday(u.timestamp) >= julianday(:starts)
  AND julianday(u.timestamp) < julianday(:ends)
  AND NOT (u.extension_id GLOB :store_id)
  AND u.status = 'completed'
"""

# A store extension id: 32 letters from a to p. Anything else is an upload's id.
STORE_ID = "[a-p]" * 32


def _utc(value: Any) -> str:
    moment = (
        value
        if isinstance(value, datetime)
        else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    )
    if moment.tzinfo is None:
        raise ValueError("a time needs its offset, for example 2026-12-22T00:00:00Z")
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _by_status(row: sqlite3.Row, prefix: str) -> Dict[str, int]:
    return {"completed": row[f"{prefix}_completed"], "failed": row[f"{prefix}_failed"]}


def _incomplete(row: sqlite3.Row, kind: str) -> Dict[str, int]:
    return {
        name: row[f"{kind}_incomplete_{name}"]
        for name in ("total", "status_differs", "no_verdict", "no_decision_version")
    }


def _evidence(connection: sqlite3.Connection, params: Dict[str, Any]) -> Dict[str, int]:
    checked = present = whole = 0
    for (raw,) in connection.execute(COMPLETED_RESULTS, params):
        checked += 1
        try:
            result = json.loads(raw)
        except (TypeError, ValueError):
            continue
        record = result.get("evidence_record") if isinstance(result, dict) else None
        if not isinstance(record, dict) or record.get("record_kind") != evidence_record.RECORD_KIND:
            continue
        present += 1
        if not evidence_record.problems(record):
            whole += 1
    return {"checked": checked, "present": present, "whole": whole}


def reconcile(
    connection: sqlite3.Connection,
    starts: Any,
    ends: Any,
    *,
    now: Optional[Any] = None,
    evidence: bool = True,
) -> Dict[str, Any]:
    """The counts for the window from ``starts`` up to ``ends`` (times with an offset)."""
    params = {
        "starts": _utc(starts),
        "ends": _utc(ends),
        "now": _utc(now or datetime.now(timezone.utc)),
        "interrupted": INTERRUPTED,
        "store_id": STORE_ID,
    }
    connection.row_factory = sqlite3.Row
    row = connection.execute(COUNTS, params).fetchone()
    counts: Dict[str, Any] = {
        "window": {"from": params["starts"], "to": params["ends"]},
        "store": {
            "attempts": row["store_attempts"],
            "in_flight": row["store_in_flight"],
            "interrupted": row["store_interrupted"],
            "interrupted_recorded": row["store_interrupted_recorded"],
            "expected": _by_status(row, "store_expected"),
            "recorded": _by_status(row, "store_recorded"),
            "missing": _by_status(row, "store_missing"),
            "incomplete": _incomplete(row, "store"),
        },
        "uploads": {
            "expected": _by_status(row, "uploads_expected"),
            "recorded": _by_status(row, "uploads_recorded"),
            "missing": _by_status(row, "uploads_missing"),
            "duplicate": row["uploads_duplicate"],
            "incomplete": _incomplete(row, "uploads"),
        },
    }
    if evidence:
        counts["evidence"] = _evidence(connection, params)
    return counts


def problems_found(counts: Dict[str, Any]) -> bool:
    """Whether anything is missing, duplicated or incomplete."""
    store, uploads = counts["store"], counts["uploads"]
    found = (
        sum(store["missing"].values())
        + store["incomplete"]["total"]
        + sum(uploads["missing"].values())
        + uploads["duplicate"]
        + uploads["incomplete"]["total"]
    )
    evidence = counts.get("evidence")
    if evidence:
        found += evidence["checked"] - evidence["whole"]
    return found > 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--from", dest="starts", required=True, help="window start, with offset")
    parser.add_argument("--to", dest="ends", required=True, help="window end, with offset")
    parser.add_argument("database", nargs="?", help="SQLite file (default: the configured one)")
    args = parser.parse_args(argv)
    if args.database:
        path = args.database
    else:
        from extension_shield.core.config import get_settings

        path = str(get_settings().database_path)
    connection = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        counts = reconcile(connection, args.starts, args.ends)
    finally:
        connection.close()
    print(json.dumps(counts, indent=2, sort_keys=True))
    return 1 if problems_found(counts) else 0


if __name__ == "__main__":
    sys.exit(main())
