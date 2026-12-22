"""The baseline and window export SQL find their window through indexes and hold nothing else.

scripts/sql/2026-12-scan-baseline.sql counts a window's scans by route, day and
hour, with their durations; 2026-12-window-export.sql returns the evidence
record each store scan of a window stored, and 2026-12-window-export-uploads.sql
those of the uploads named on its UPLOAD line only, to rebuild and verify a
compare window offline. Each refuses to run unless every read goes through an
index condition, and 2026-12-history-window-indexes.sql adds the indexes they
need. The Postgres tests need a scratch database named as in
test_history_reconcile.py (HISTORY_RECONCILE_PSQL); CI has none, so they are
skipped there.
"""

import csv
import io
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from extension_shield.api.scan_attempts import INTERRUPTED
from extension_shield.governance import evidence_record as er
from tests.api.test_history_reconcile import (
    _json_documents,
    _postgres_schema,
    _psql,
    _run,
    _sql_literal,
    _with_window,
)

ROOT = Path(__file__).resolve().parents[2]
SQL = ROOT / "scripts" / "sql"
BASELINE = SQL / "2026-12-scan-baseline.sql"
EXPORT = SQL / "2026-12-window-export.sql"
UPLOADS = SQL / "2026-12-window-export-uploads.sql"
INDEXES = SQL / "2026-12-history-window-indexes.sql"
RECONCILE = SQL / "2026-12-history-reconcile.sql"
CASES = ROOT / "tests" / "conformance" / "cases"

STARTS = datetime(2026, 12, 10, tzinfo=timezone.utc)
ENDS = datetime(2026, 12, 12, tzinfo=timezone.utc)
STORE_A = "abcdefghijklmnopabcdefghijklmnop"
STORE_B = "bcdefghijklmnopabcdefghijklmnopa"
STORE_C = "cdefghijklmnopabcdefghijklmnopab"
STORE_D = "defghijklmnopabcdefghijklmnopabc"
UPLOAD = "5f2c1e0a-6b7d-4c3e-9a10-2b3c4d5e6f70"  # an upload id is a UUID
OTHER_UPLOAD = "9a7d3c2b-1e4f-4a5b-8c6d-7e8f9a0b1c2d"  # another user's upload, same window
OWNER = "owner-cnry4u2x"
REPORT_ONLY = "cnryreportq7v1"  # a field of a stored report that no output may hold


def _query(path):
    match = re.search(r"\$query\$\n(.*?)\n\$query\$", path.read_text(encoding="utf-8"), re.S)
    assert match, path
    return match.group(1)


def _plan_checks(path):
    return re.findall(r"jsonb_path_exists\(plan, '(.*?)'\)", path.read_text(encoding="utf-8"), re.S)


def _record(case):
    return json.loads((CASES / f"{case}.json").read_text(encoding="utf-8"))["evidence_record"]


def _at(day, hour, minute=0, second=0):
    return datetime(2026, 12, day, hour, minute, second, tzinfo=timezone.utc)


def _text_time(moment):
    """A history record's time, as the API writes it."""
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# attempt id, extension, attempt status, lease end, error.
ATTEMPTS = [
    ("a1", STORE_A, "completed", _at(10, 5, 0, 30), None),
    ("a6", STORE_A, "completed", _at(11, 2, 0, 30), None),
    ("a2", STORE_B, "failed", _at(11, 13, 10), "The download failed."),
    ("a3", STORE_C, "failed", _at(11, 8), INTERRUPTED),
    # Outside the window: a lease that ended after it, and one that ended before.
    ("a4", STORE_D, "completed", _at(12, 0, 0, 30), None),
    ("a5", STORE_A, "completed", _at(9, 23, 59), None),
]
# The history record of each attempt that has one: status, started, seconds, and the
# conformance case whose evidence record it stored, or None.
HISTORY = {
    "a1": ("completed", _at(10, 5), 20, "version-1-1-langgraph"),
    "a6": ("completed", _at(11, 2), 10, "version-1-1-typed"),
    "a2": ("failed", _at(11, 13, 9), 5, None),
    "a4": ("completed", _at(11, 23, 59, 50), 30, "version-1-1-langgraph"),
    "a5": ("completed", _at(9, 23, 58), 40, "version-1-1-langgraph"),
}
# extension, report written, status. Each extension keeps its latest report.
REPORTS = [
    (STORE_A, _at(11, 2, 0, 10), "completed"),
    (STORE_B, _at(11, 13, 9, 5), "failed"),
    (STORE_D, _at(12, 0, 0, 20), "completed"),
    (UPLOAD, _at(11, 20, 0, 40), "completed"),
    (OTHER_UPLOAD, _at(11, 21, 0, 30), "completed"),
]
# The history records of the two uploads: scan id, upload, and as HISTORY.
UPLOAD_HISTORY = [
    ("u1", UPLOAD, ("completed", _at(11, 20), 40, "version-1-1-typed")),
    ("u0", UPLOAD, ("completed", _at(9, 20), 40, "version-1-1-typed")),  # before the window
    ("u2", OTHER_UPLOAD, ("completed", _at(11, 21), 30, "version-1-1-langgraph")),
]


def _history_row(scan_id, extension_id, source, history):
    status, started, seconds, case = history
    stored = {"extension_id": extension_id, "status": status, REPORT_ONLY: REPORT_ONLY}
    if case is not None:
        stored["evidence_record"] = _record(case)
    return (
        "insert into scan_records (scan_id, subject, extension_id, source, user_id, status,"
        " started_at, finished_at, order_key, pointer_outcome, result) values"
        f" ({_sql_literal(scan_id)}, 'fixture', {_sql_literal(extension_id)},"
        f" {_sql_literal(source)}, {_sql_literal(OWNER)}, {_sql_literal(status)},"
        f" {_sql_literal(_text_time(started))},"
        f" {_sql_literal(_text_time(started + timedelta(seconds=seconds)))},"
        f" {_sql_literal(scan_id)}, 'fixture', {_sql_literal(json.dumps(stored))}::jsonb);"
    )


def _rows():
    lines = []
    for attempt_id, extension_id, status, lease, error in ATTEMPTS:
        lines.append(
            "insert into scan_attempts (attempt_id, extension_id, status, lease_expires_at, error)"
            f" values ({_sql_literal(attempt_id)}, {_sql_literal(extension_id)},"
            f" {_sql_literal(status)}, {_sql_literal(lease.isoformat())}, {_sql_literal(error)});"
        )
        if attempt_id in HISTORY:
            lines.append(_history_row(attempt_id, extension_id, "webstore", HISTORY[attempt_id]))
    for extension_id, written, status in REPORTS:
        source = "upload" if extension_id in (UPLOAD, OTHER_UPLOAD) else "webstore"
        lines.append(
            "insert into scan_results (extension_id, scanned_at, status, source, user_id) values"
            f" ({_sql_literal(extension_id)}, {_sql_literal(written.isoformat())},"
            f" {_sql_literal(status)}, {_sql_literal(source)}, {_sql_literal(OWNER)});"
        )
    for scan_id, upload, history in UPLOAD_HISTORY:
        lines.append(_history_row(scan_id, upload, "upload", history))
    return "\n".join(lines)


def _database(psql, *, indexes):
    script = _postgres_schema() + (INDEXES.read_text(encoding="utf-8") if indexes else "")
    _run(psql, script + "\n" + _rows() + "\nanalyze;")


def _windowed(path):
    return _with_window(path.read_text(encoding="utf-8"), STARTS, ENDS)


UPLOAD_LINE = re.compile(r"(uploads constant text := )'[^']*'(;\s+-- UPLOAD)")


def _naming(text, uploads):
    """The upload export with these ids on its UPLOAD line, as the copy that is run has."""
    assert len(UPLOAD_LINE.findall(text)) == 1
    return UPLOAD_LINE.sub(
        lambda m: m.group(1) + _sql_literal(" ".join(uploads)) + m.group(2), text
    )


def _csv_rows(psql, script, width):
    printed = _run(psql + ["--csv"], script).stdout
    return [row for row in csv.reader(io.StringIO(printed)) if len(row) == width]


# --- the files ------------------------------------------------------------------------


def test_each_file_reads_one_window_through_the_reconciliations_plan_check():
    for path in (BASELINE, EXPORT, UPLOADS):
        text = path.read_text(encoding="utf-8")
        _with_window(text, STARTS, ENDS)  # exactly one WINDOW line
        assert _plan_checks(path) == _plan_checks(RECONCILE), path
        assert "set_config('transaction_read_only', 'on', true)" in text
        assert "set_config('enable_seqscan', 'off', true)" in text
    # Each history lookup of the baseline and the store export is fenced, so it runs
    # for each row of the window and is never planned as a join that reads the whole
    # table. The upload export looks its records up by the named ids alone.
    for path in (BASELINE, EXPORT):
        query = _query(path)
        assert len(re.findall(r"from scan_records r\b", query)) == len(
            re.findall(r"offset 0  -- looked up for each", query)
        ), path
    query = _query(UPLOADS)
    assert re.findall(r"\b(scan_attempts|scan_records|scan_results)\b", query) == ["scan_records"]
    assert "where r.extension_id = any($1)" in query


def test_the_baseline_reads_no_stored_report_and_no_user():
    query = _query(BASELINE)
    for word in ("result", "shadow", "user_id", "evidence_record"):
        assert not re.search(rf"\b{word}\b", query), word


def test_the_exports_read_only_the_record_of_a_stored_report_and_no_user():
    for path in (EXPORT, UPLOADS):
        query = _query(path)
        assert re.findall(r"\bresult\b[^\n]*", query) == [
            "result -> 'evidence_record' as evidence_record"
        ], path
        assert not re.search(r"\b(user_id|shadow|subject|verdict)\b", query), path
    assert "scan_results" not in _query(EXPORT)  # store scans come from their attempts


def test_interrupted_attempts_and_store_ids_are_named_as_the_api_names_them():
    query = _query(BASELINE)
    assert f"'{INTERRUPTED}'" in query
    assert "~ '^[a-p]{32}$'" in query


def test_the_upload_line_is_empty_in_the_repository_and_takes_only_upload_ids():
    text = UPLOADS.read_text(encoding="utf-8")
    assert UPLOAD_LINE.findall(text) == [("uploads constant text := ", ";  -- UPLOAD")]
    assert "''" in UPLOAD_LINE.search(text).group(0)
    assert "'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'" in text


def test_the_index_file_creates_only_what_is_missing_and_names_them_as_production_does():
    text = INDEXES.read_text(encoding="utf-8")
    created = re.findall(r"create index (if not exists )?(\w+)\s+on (\w+) \(([^)]*)\)", text)
    assert [(c[0], c[1], c[2], c[3]) for c in created] == [
        ("if not exists ", "scan_attempts_lease_expires_at", "scan_attempts", "lease_expires_at"),
        ("if not exists ", "scan_records_extension_id", "scan_records", "extension_id"),
        ("if not exists ", "idx_scanned_at", "scan_results", "scanned_at desc"),
    ]


# --- on a scratch Postgres database --------------------------------------------------


def test_without_the_window_indexes_each_file_refuses_and_gives_nothing():
    psql = _psql()
    _database(psql, indexes=False)
    for path, words in (
        (BASELINE, "scan baseline refused"),
        (EXPORT, "window export refused"),
        (UPLOADS, "upload export refused"),
    ):
        script = _windowed(path)
        if path == UPLOADS:
            script = _naming(script, [UPLOAD])
        refused = _run(psql, script, check=False)
        assert refused.returncode != 0, path
        assert words in refused.stderr, path
        # A tool that carries on past the error gets nothing from the last statement.
        stop = psql.index("ON_ERROR_STOP=1")
        carried_on = psql[: stop - 1] + psql[stop + 1 :]
        printed = _run(carried_on, script, check=False).stdout
        assert printed.strip() in ("", "cleared"), (path, printed[:200])


def test_the_baseline_counts_what_the_window_holds():
    psql = _psql()
    _database(psql, indexes=True)
    printed = _run(psql, _windowed(BASELINE)).stdout
    baseline = _json_documents(printed)[-1]

    assert baseline["reports"] == {
        "store": {"completed": 1, "failed": 1},
        "upload": {"completed": 2},
    }
    assert baseline["history"] == {
        "store": {
            # a1 (20 s) and a6 (10 s): two scans of one extension, both seen.
            "completed": {"count": 2, "timed": 2, "p50_s": 15.0, "p95_s": 19.5, "max_s": 20.0},
            "failed": {"count": 1, "timed": 1, "p50_s": 5.0, "p95_s": 5.0, "max_s": 5.0},
        },
        "upload": {
            # u1 (40 s) and u2 (30 s); u0 finished before the window.
            "completed": {"count": 2, "timed": 2, "p50_s": 35.0, "p95_s": 39.5, "max_s": 40.0}
        },
    }
    assert baseline["by_day"] == {
        "2026-12-10": {"store": 1},
        "2026-12-11": {"store": 2, "upload": 2},
    }
    assert baseline["by_hour"] == {
        "02": {"store": 1},
        "05": {"store": 1},
        "13": {"store": 1},
        "20": {"upload": 1},
        "21": {"upload": 1},
    }
    assert baseline["attempts"] == {"completed": 2, "failed": 1, "interrupted": 1}
    assert OWNER not in printed and REPORT_ONLY not in printed


def test_the_store_export_gives_each_attempt_of_the_window_and_the_record_it_stored():
    psql = _psql()
    _database(psql, indexes=True)
    rows = _csv_rows(psql, _windowed(EXPORT), 6)

    assert [row[:3] for row in rows] == [
        ["a1", "completed", "completed"],
        ["a6", "completed", "completed"],
        ["a2", "failed", "failed"],
        ["a3", "failed", ""],  # interrupted: no history record
    ]
    assert rows[0][3:5] == [_text_time(_at(10, 5)), _text_time(_at(10, 5, 0, 20))]
    for row, case in ((rows[0], "version-1-1-langgraph"), (rows[1], "version-1-1-typed")):
        stored = json.loads(row[5])
        assert stored == _record(case)
        assert er.problems(stored) == []  # whole after Postgres stored and printed it
    assert rows[2][5] == rows[3][5] == ""
    printed = "\n".join(",".join(row) for row in rows)
    assert OWNER not in printed and REPORT_ONLY not in printed


def test_the_upload_export_gives_only_the_named_upload_never_another_in_the_window():
    psql = _psql()
    _database(psql, indexes=True)
    rows = _csv_rows(psql, _naming(_windowed(UPLOADS), [UPLOAD]), 5)

    # u2, another user's upload in the same window, and u0, before it, are not returned.
    assert [row[:2] for row in rows] == [["u1", "completed"]]
    assert rows[0][2:4] == [_text_time(_at(11, 20)), _text_time(_at(11, 20, 0, 40))]
    stored = json.loads(rows[0][4])
    assert stored == _record("version-1-1-typed") and er.problems(stored) == []
    printed = "\n".join(",".join(row) for row in rows)
    assert OWNER not in printed and REPORT_ONLY not in printed

    both = _csv_rows(psql, _naming(_windowed(UPLOADS), [OTHER_UPLOAD, UPLOAD]), 5)
    assert [row[0] for row in both] == ["u1", "u2"]


def test_the_upload_export_with_its_line_empty_reads_nothing_and_returns_nothing():
    psql = _psql()
    _database(psql, indexes=False)  # nothing is read, so not even the plan check runs
    done = _run(psql + ["--csv"], _windowed(UPLOADS))
    assert done.returncode == 0
    assert not [line for line in done.stdout.splitlines() if line.strip()], done.stdout[:200]


def test_the_upload_export_refuses_anything_but_upload_ids():
    psql = _psql()
    _database(psql, indexes=True)
    for named in ([STORE_A], [UPLOAD, STORE_A], ["u1"], [UPLOAD.upper()], ["' or true --"]):
        refused = _run(psql, _naming(_windowed(UPLOADS), named), check=False)
        assert refused.returncode != 0, named
        assert "upload export refused: the UPLOAD line holds" in refused.stderr, named
