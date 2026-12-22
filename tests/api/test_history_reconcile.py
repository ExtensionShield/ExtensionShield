"""Each scan that ends is owed a history record, and the reconciliation counts both.

Real scans through the API, with nothing leaving the machine, show the clean
count and the count when every history write is lost. Rows written in place
show each other count: duplicates, incomplete records, interrupted and running
attempts, the window's edges and the evidence check. The Postgres form of the
query (scripts/sql/2026-12-history-reconcile.sql) is checked against the SQLite
form where a scratch Postgres database is named (see ``_psql``); CI has none,
so those tests are skipped there.
"""

import importlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import uuid
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import pytest
from fastapi.testclient import TestClient

from extension_shield.api.database import Database, _is_extension_id
from extension_shield.api.scan_attempts import INTERRUPTED
from extension_shield.core import intake, store_download, store_page
from extension_shield.core.chrome_stats import ChromeStatsClient
from extension_shield.core.config import get_settings
from extension_shield.governance import evidence_record
from scripts import reconcile_scan_history as reconcile_script
from scripts.reconcile_scan_history import STORE_ID, problems_found, reconcile
from tests.pipeline.helpers import MODEL_SETTINGS
from tests.provider_stub import outside_network_refused, sample_package

main = importlib.import_module("extension_shield.api.main")

ROOT = Path(__file__).resolve().parents[2]
SQL = ROOT / "scripts" / "sql" / "2026-12-history-reconcile.sql"
OWNER = "reconcile-owner"
AUTH = {"Authorization": "Bearer synthetic"}
STORE_A = "abcdefghijklmnopabcdefghijklmnop"
STORE_B = "bcdefghijklmnopabcdefghijklmnopa"
STORE_C = "cdefghijklmnopabcdefghijklmnopab"
STORE_D = "defghijklmnopabcdefghijklmnopabc"
BROKEN_PACKAGE = b"PK\x03\x04" + b"\x00" * 64


def _url(extension_id):
    return f"https://chromewebstore.google.com/detail/sample/{extension_id}"


def _iso(moment):
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


# --- real scans through the API ----------------------------------------------


@pytest.fixture
def api(monkeypatch, tmp_path):
    """The API with its storage, database and results in ``tmp_path``, and no model."""
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    for name in MODEL_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "_get_current_user_id", lambda request: OWNER)
    monkeypatch.setattr(main, "_attach_store_status", lambda _payload: None)
    monkeypatch.setattr(store_page, "fetch_listing_page", lambda url: None)
    monkeypatch.setattr(ChromeStatsClient, "details", lambda self, _id: None)
    package = tmp_path / "package.zip"
    package.write_bytes(sample_package())

    def download(url):
        if STORE_B in url:
            raise RuntimeError("download refused for this test")
        copy = tmp_path / f"downloaded-{uuid.uuid4().hex}.zip"
        shutil.copyfile(package, copy)
        return {"file_path": str(copy), "file_hash": "unused"}

    monkeypatch.setattr(store_download, "download_from_store", download)
    intake._received.clear()  # pylint: disable=protected-access
    if main.limiter is not None:
        main.limiter.reset()
    tables = (
        main.scan_results,
        main.scan_status,
        main.scan_source,
        main.scan_user_ids,
        main.deep_scan_usage,
        main._last_deep_scan_at,  # pylint: disable=protected-access
        main._running_store_scans,  # pylint: disable=protected-access
        main._failed_refresh_at,  # pylint: disable=protected-access
    )
    with ExitStack() as stack:
        for table in tables:
            stack.enter_context(mock.patch.dict(table, {}, clear=True))
        yield TestClient(main.app)
    if main.limiter is not None:
        main.limiter.reset()
    intake._received.clear()  # pylint: disable=protected-access
    monkeypatch.undo()
    get_settings.cache_clear()


def _plant_attempt(path, attempt_id, extension_id, status, lease, error=None):
    with sqlite3.connect(path) as connection:
        connection.execute(
            "INSERT INTO scan_attempts (attempt_id, extension_id, status, lease_expires_at, error)"
            " VALUES (?, ?, ?, ?, ?)",
            (attempt_id, extension_id, status, _iso(lease), error),
        )


def _scan_everything(api, tmp_path):
    """Two store scans and two uploads, one of each completed and failed, and three
    attempts that never finished: one a scan took over, one left running, one still
    running. Returns the window that holds them."""
    db_path = tmp_path / "scan.db"
    now = datetime.now(timezone.utc)
    _plant_attempt(db_path, "taken-over", STORE_A, "running", now - timedelta(minutes=5))
    _plant_attempt(db_path, "left-running", STORE_C, "running", now - timedelta(minutes=5))
    _plant_attempt(db_path, "still-running", STORE_D, "running", now + timedelta(minutes=30))
    with outside_network_refused() as attempts:
        for extension_id in (STORE_A, STORE_B):
            response = api.post("/api/scan/trigger", json={"url": _url(extension_id)})
            assert response.status_code == 200, response.text
        for body in (sample_package(), BROKEN_PACKAGE):
            response = api.post(
                "/api/scan/upload",
                files={"file": ("sample.zip", body, "application/zip")},
                headers=AUTH,
            )
            assert response.status_code == 200, response.text
    assert attempts == []
    return now - timedelta(hours=1), now + timedelta(hours=1)


def _statuses(db_path):
    with sqlite3.connect(db_path) as connection:
        attempts = dict(connection.execute("SELECT attempt_id, status FROM scan_attempts"))
        saved = sorted(
            (_is_extension_id(extension_id), status)
            for extension_id, status in connection.execute(
                "SELECT extension_id, status FROM scan_results"
            )
        )
    return attempts, saved


def test_real_scans_are_each_counted_once_as_recorded(api, tmp_path):
    starts, ends = _scan_everything(api, tmp_path)
    attempts, saved = _statuses(tmp_path / "scan.db")
    assert attempts["taken-over"] == "failed" and attempts["left-running"] == "running"
    assert saved == [(False, "completed"), (False, "failed"), (True, "completed"), (True, "failed")]

    with sqlite3.connect(tmp_path / "scan.db") as connection:
        counts = reconcile(connection, starts, ends)

    assert counts["store"] == {
        "attempts": 5,
        "in_flight": 1,
        "interrupted": 2,
        "interrupted_recorded": 0,
        "expected": {"completed": 1, "failed": 1},
        "recorded": {"completed": 1, "failed": 1},
        "missing": {"completed": 0, "failed": 0},
        "incomplete": {"total": 0, "status_differs": 0, "no_verdict": 0, "no_decision_version": 0},
    }
    assert counts["uploads"] == {
        "expected": {"completed": 1, "failed": 1},
        "recorded": {"completed": 1, "failed": 1},
        "missing": {"completed": 0, "failed": 0},
        "duplicate": 0,
        "incomplete": {"total": 0, "status_differs": 0, "no_verdict": 0, "no_decision_version": 0},
    }
    # Both completed scans stored a whole evidence record with their history record.
    assert counts["evidence"] == {"checked": 2, "present": 2, "whole": 2}
    assert problems_found(counts) is False


def test_real_scans_whose_history_writes_are_lost_are_each_counted_missing(
    api, tmp_path, monkeypatch, caplog
):
    def refuse(*_args, **_kwargs):
        raise RuntimeError("history write refused for this test")

    monkeypatch.setattr(main.db.scan_history, "record_scan", refuse)
    with caplog.at_level("WARNING"):
        starts, ends = _scan_everything(api, tmp_path)

    # The scans themselves are unaffected: each attempt and report is saved as before.
    attempts, saved = _statuses(tmp_path / "scan.db")
    assert sorted(attempts.values()) == ["completed", "failed", "failed", "running", "running"]
    assert saved == [(False, "completed"), (False, "failed"), (True, "completed"), (True, "failed")]
    with sqlite3.connect(tmp_path / "scan.db") as connection:
        assert connection.execute("SELECT count(*) FROM scan_records").fetchone() == (0,)
        counts = reconcile(connection, starts, ends)

    assert counts["store"]["expected"] == {"completed": 1, "failed": 1}
    assert counts["store"]["recorded"] == {"completed": 0, "failed": 0}
    assert counts["store"]["missing"] == {"completed": 1, "failed": 1}
    assert counts["uploads"]["expected"] == {"completed": 1, "failed": 1}
    assert counts["uploads"]["missing"] == {"completed": 1, "failed": 1}
    assert counts["evidence"] == {"checked": 0, "present": 0, "whole": 0}
    assert problems_found(counts) is True
    lost = [r for r in caplog.records if r.getMessage() == "[record_scan SQLite] failed"]
    assert len(lost) == 4


# --- rows written in place ---------------------------------------------------

NOW = datetime.now(timezone.utc).replace(microsecond=0)
T = NOW - timedelta(hours=3)
WINDOW = (T, NOW + timedelta(hours=1))
DECIDED = {"final_verdict": "NEEDS_REVIEW", "decision_version": "2.4.0"}


def _upload_id(name):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, name))


def _store_id(attempt_id):
    """A store id of its own for each planted attempt: one extension runs one scan at a time."""
    shift = int(attempt_id[1:])
    return ("abcdefghijklmnop" * 2)[shift : shift + 16] * 2


def _record(scan_id, extension_id, status, *, decision=DECIDED, evidence=None, source="webstore"):
    """A history row as the writer stores it; ``result`` holds only what the checks read."""
    result = {"extension_id": extension_id, "status": status, "source": source}
    if decision is not None:
        result["governance_bundle"] = {"decision": dict(decision)}
    if evidence is not None:
        result["evidence_record"] = evidence
    return {"scan_id": scan_id, "extension_id": extension_id, "status": status, "result": result}


def _dataset():
    """Attempts, upload rows and history rows covering every count, with what each should give."""
    attempts = [
        # (attempt id, status, lease end, error, record status or None)
        ("s01", "completed", T + timedelta(minutes=10), None, "completed"),
        ("s02", "failed", T + timedelta(minutes=20), "Could not download", "failed"),
        ("s03", "completed", T + timedelta(minutes=30), None, None),
        ("s04", "failed", T + timedelta(minutes=40), "Could not download", None),
        ("s05", "running", T + timedelta(minutes=50), None, None),
        ("s06", "failed", T + timedelta(minutes=55), INTERRUPTED, None),
        ("s07", "failed", T + timedelta(minutes=56), INTERRUPTED, "completed"),
        ("s08", "completed", T + timedelta(minutes=60), None, "failed"),
        ("s09", "completed", T + timedelta(minutes=70), None, "undecided"),
        ("s10", "running", NOW + timedelta(minutes=30), None, None),
        ("s11", "completed", T - timedelta(minutes=10), None, None),
        ("s12", "completed", WINDOW[1], None, None),
        ("s13", "completed", WINDOW[0], None, "completed"),
    ]
    uploads = [
        # (name, status, scan time, record statuses)
        ("u01", "completed", T + timedelta(minutes=5), ["completed"]),
        ("u02", "failed", T + timedelta(minutes=15), ["failed"]),
        ("u03", "completed", T + timedelta(minutes=25), []),
        ("u04", "failed", T + timedelta(minutes=35), []),
        ("u05", "completed", T + timedelta(minutes=45), ["completed", "completed"]),
        ("u06", "completed", T + timedelta(minutes=65), ["no_decision_version"]),
        ("u07", "completed", T - timedelta(hours=1), []),
    ]
    store_rows = [(STORE_A, "completed", T + timedelta(minutes=5))]
    expected = {
        "store": {
            "attempts": 11,
            "in_flight": 1,
            "interrupted": 3,
            "interrupted_recorded": 1,
            "expected": {"completed": 5, "failed": 2},
            "recorded": {"completed": 4, "failed": 1},
            "missing": {"completed": 1, "failed": 1},
            "incomplete": {
                "total": 2,
                "status_differs": 1,
                "no_verdict": 1,
                "no_decision_version": 1,
            },
        },
        "uploads": {
            "expected": {"completed": 4, "failed": 2},
            "recorded": {"completed": 3, "failed": 1},
            "missing": {"completed": 1, "failed": 1},
            "duplicate": 1,
            "incomplete": {
                "total": 1,
                "status_differs": 0,
                "no_verdict": 0,
                "no_decision_version": 1,
            },
        },
    }
    records = []
    for attempt_id, _status, _lease, _error, record_status in attempts:
        if record_status == "undecided":
            records.append(_record(attempt_id, _store_id(attempt_id), "completed", decision=None))
        elif record_status:
            records.append(_record(attempt_id, _store_id(attempt_id), record_status))
    for name, _status, _when, statuses in uploads:
        for number, status in enumerate(statuses):
            scan_id = f"{name}-record-{number}"
            if status == "no_decision_version":
                records.append(
                    _record(
                        scan_id,
                        _upload_id(name),
                        "completed",
                        decision={"final_verdict": "ALLOW"},
                        source="upload",
                    )
                )
            else:
                # A failed upload's result names no source, as the API stores it.
                source = "upload" if status == "completed" else None
                records.append(_record(scan_id, _upload_id(name), status, source=source))
    return attempts, uploads, store_rows, records, expected


def _write_sqlite(path, attempts, uploads, store_rows, records):
    database = Database(str(path))
    with sqlite3.connect(path) as connection:
        for attempt_id, status, lease, error, _record_status in attempts:
            connection.execute(
                "INSERT INTO scan_attempts (attempt_id, extension_id, status, lease_expires_at,"
                " error) VALUES (?, ?, ?, ?, ?)",
                (attempt_id, _store_id(attempt_id), status, _iso(lease), error),
            )
    for name, status, when, _statuses in uploads:
        source = "upload" if status == "completed" else None
        row = {"extension_id": _upload_id(name), "status": status, "timestamp": _iso(when)}
        if source:
            row["source"] = source
        assert database.save_scan_result(row)
    for extension_id, status, when in store_rows:
        assert database.save_scan_result(
            {"extension_id": extension_id, "status": status, "timestamp": _iso(when)}
        )
    for record in records:
        database.scan_history.record_scan(record["result"], scan_id=record["scan_id"], started_at=T)
    return database


def _counts(path, **kwargs):
    with sqlite3.connect(path) as connection:
        return reconcile(connection, *WINDOW, **kwargs)


def test_each_count_is_found_where_it_was_planted(tmp_path):
    attempts, uploads, store_rows, records, expected = _dataset()
    _write_sqlite(tmp_path / "t.db", attempts, uploads, store_rows, records)

    counts = _counts(tmp_path / "t.db", evidence=False)

    assert counts["store"] == expected["store"]
    assert counts["uploads"] == expected["uploads"]
    assert problems_found(counts) is True


def test_a_clean_window_counts_nothing_wrong(tmp_path):
    attempts, uploads, store_rows, records, _expected = _dataset()
    kept = {"s01", "s02", "s05", "s06", "s10", "s13"}
    attempts = [a for a in attempts if a[0] in kept]
    uploads = [u for u in uploads if u[0] in ("u01", "u02")]
    records = [
        r for r in records if r["scan_id"] in kept or r["scan_id"].split("-")[0] in ("u01", "u02")
    ]
    _write_sqlite(tmp_path / "t.db", attempts, uploads, store_rows, records)

    counts = _counts(tmp_path / "t.db", evidence=False)

    assert (
        counts["store"]["expected"]
        == counts["store"]["recorded"]
        == {
            "completed": 2,
            "failed": 1,
        }
    )
    assert (
        counts["uploads"]["expected"]
        == counts["uploads"]["recorded"]
        == {
            "completed": 1,
            "failed": 1,
        }
    )
    assert counts["store"]["interrupted"] == 2 and counts["store"]["in_flight"] == 1
    assert problems_found(counts) is False


def test_a_store_scan_cannot_be_recorded_twice(tmp_path):
    database = Database(str(tmp_path / "t.db"))
    record = _record("s01", STORE_B, "completed")
    database.scan_history.record_scan(record["result"], scan_id="s01", started_at=T)
    with pytest.raises(sqlite3.IntegrityError):
        database.scan_history.record_scan(record["result"], scan_id="s01", started_at=T)


def test_the_evidence_check_reads_each_completed_record(tmp_path):
    # A whole record is shown by the real scans above.
    attempts = [
        ("s01", "completed", T + timedelta(minutes=10), None, "completed"),
        ("s02", "completed", T + timedelta(minutes=20), None, "completed"),
        ("s03", "failed", T + timedelta(minutes=30), "Could not download", "failed"),
    ]
    altered = {"record_kind": evidence_record.RECORD_KIND, "record_version": "1.1"}
    records = [
        _record("s01", _store_id("s01"), "completed"),
        _record("s02", _store_id("s02"), "completed", evidence=altered),
        _record("s03", _store_id("s03"), "failed", decision=None),
    ]
    _write_sqlite(tmp_path / "t.db", attempts, [], [], records)

    counts = _counts(tmp_path / "t.db")

    # Two completed records: one without a record, one with a record that is not whole.
    assert counts["evidence"] == {"checked": 2, "present": 1, "whole": 0}
    assert problems_found(counts) is True


def test_the_script_prints_counts_only(tmp_path, capsys):
    attempts, uploads, store_rows, records, _expected = _dataset()
    _write_sqlite(tmp_path / "t.db", attempts, uploads, store_rows, records)

    status = reconcile_script.main(
        ["--from", _iso(WINDOW[0]), "--to", _iso(WINDOW[1]), str(tmp_path / "t.db")]
    )

    printed = capsys.readouterr().out
    counts = json.loads(printed)
    assert status == 1
    assert counts["store"]["missing"] == {"completed": 1, "failed": 1}
    for name, *_rest in uploads:
        assert _upload_id(name) not in printed
    for attempt_id, *_rest in attempts:
        assert f'"{attempt_id}"' not in printed
    assert STORE_A not in printed and STORE_B not in printed


def test_a_window_needs_times_with_an_offset(tmp_path):
    Database(str(tmp_path / "t.db"))
    with sqlite3.connect(tmp_path / "t.db") as connection, pytest.raises(ValueError):
        reconcile(connection, "2026-12-22T00:00:00", "2026-12-23T00:00:00Z")


# --- the Postgres form --------------------------------------------------------


def _query_text():
    text = SQL.read_text(encoding="utf-8")
    match = re.search(r"\$query\$\n(.*?)\n\$query\$", text, re.S)
    assert match, "the query is written between $query$ markers"
    return match.group(1)


def _with_window(text, starts, ends):
    line = re.compile(
        r"timestamptz '[^']*' as starts,\n(\s+)timestamptz '[^']*' as ends(\s+-- WINDOW)"
    )
    assert len(line.findall(text)) == 1
    return line.sub(
        lambda m: f"timestamptz '{_iso(starts)}' as starts,\n{m.group(1)}"
        f"timestamptz '{_iso(ends)}' as ends{m.group(2)}",
        text,
    )


def test_the_postgres_query_never_reads_a_stored_report():
    query = _query_text()
    assert not re.search(r"\bresult\b", query)
    assert not re.search(r"\bshadow\b", query)


def test_both_forms_name_interrupted_attempts_and_store_ids_as_the_api_does():
    query = _query_text()
    assert f"'{INTERRUPTED}'" in query
    assert "!~ '^[a-p]{32}$'" in query
    assert re.fullmatch(r"(\[a-p\]){32}", STORE_ID)
    assert _is_extension_id("a" * 32) and not _is_extension_id(_upload_id("x"))


def _psql():
    """A command that runs psql against a scratch database, from HISTORY_RECONCILE_PSQL.

    For example ``docker exec -i history-pg psql -U postgres -d history_reconcile_test``.
    The tests drop and create tables there, so the database's name must start with
    ``history_reconcile_test``.
    """
    command = os.environ.get("HISTORY_RECONCILE_PSQL")
    if not command:
        pytest.skip("no scratch Postgres database named (HISTORY_RECONCILE_PSQL)")
    run = shlex.split(command) + ["-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-f", "-"]
    name = subprocess.run(
        run, input="select current_database();", capture_output=True, text=True, check=True
    ).stdout.strip()
    if not name.startswith("history_reconcile_test"):
        pytest.fail("HISTORY_RECONCILE_PSQL must name a database called history_reconcile_test*")
    return run


def _sql_literal(value):
    if value is None:
        return "null"
    return "'" + str(value).replace("'", "''") + "'"


# scan_results is not defined in this repository. These are the columns the
# reconciliation reads, with the types it assumes: the extension id is the key
# reports are upserted on, and scanned_at is a timestamp with time zone.
ASSUMED_SCAN_RESULTS = """
create table scan_results (
    extension_id text primary key,
    scanned_at timestamptz,
    status text not null,
    source text default 'webstore',
    user_id text,
    visibility text default 'public'
);
"""

ROLES = """
do $$
begin
    if not exists (select 1 from pg_roles where rolname = 'anon') then
        create role anon nologin;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'authenticated') then
        create role authenticated nologin;
    end if;
    if not exists (select 1 from pg_roles where rolname = 'service_role') then
        create role service_role nologin;
    end if;
end
$$;
"""


def _postgres_schema():
    return "\n".join(
        [
            ROLES,
            "drop table if exists scan_attempts, scan_records, scan_results, scan_artifacts,"
            " current_reports, allow_floor cascade;",
            (ROOT / "scripts/sql/2026-12-scan-attempts.sql").read_text(encoding="utf-8"),
            (ROOT / "scripts/sql/2026-12-scan-history.sql").read_text(encoding="utf-8"),
            ASSUMED_SCAN_RESULTS,
        ]
    )


def _postgres_rows(attempts, uploads, store_rows, records):
    lines = []
    for attempt_id, status, lease, error, _record_status in attempts:
        lines.append(
            "insert into scan_attempts (attempt_id, extension_id, status, lease_expires_at, error)"
            f" values ({_sql_literal(attempt_id)}, {_sql_literal(_store_id(attempt_id))},"
            f" {_sql_literal(status)}, {_sql_literal(_iso(lease))}, {_sql_literal(error)});"
        )
    for name, status, when, _statuses in uploads:
        source = "upload" if status == "completed" else "webstore"
        lines.append(
            "insert into scan_results (extension_id, scanned_at, status, source) values"
            f" ({_sql_literal(_upload_id(name))}, {_sql_literal(_iso(when))},"
            f" {_sql_literal(status)}, {_sql_literal(source)});"
        )
    for extension_id, status, when in store_rows:
        lines.append(
            "insert into scan_results (extension_id, scanned_at, status) values"
            f" ({_sql_literal(extension_id)}, {_sql_literal(_iso(when))}, {_sql_literal(status)});"
        )
    for record in records:
        result = record["result"]
        decision = (result.get("governance_bundle") or {}).get("decision") or {}
        lines.append(
            "insert into scan_records (scan_id, subject, extension_id, source, status, verdict,"
            " decision_version, started_at, finished_at, order_key, pointer_outcome, result)"
            f" values ({_sql_literal(record['scan_id'])}, 'fixture',"
            f" {_sql_literal(record['extension_id'])}, {_sql_literal(result.get('source'))},"
            f" {_sql_literal(record['status'])}, {_sql_literal(decision.get('final_verdict'))},"
            f" {_sql_literal(decision.get('decision_version'))}, 'fixture', 'fixture',"
            f" {_sql_literal(record['scan_id'])}, 'fixture', '{{}}'::jsonb);"
        )
    return "\n".join(lines)


def _run(psql, script, check=True):
    return subprocess.run(psql, input=script, capture_output=True, text=True, check=check)


def test_the_postgres_query_counts_what_the_sqlite_query_counts(tmp_path):
    psql = _psql()
    attempts, uploads, store_rows, records, expected = _dataset()
    _write_sqlite(tmp_path / "t.db", attempts, uploads, store_rows, records)
    _run(psql, _postgres_schema() + _postgres_rows(attempts, uploads, store_rows, records))

    printed = _run(psql, _with_window(_query_text(), *WINDOW) + ";").stdout
    postgres = json.loads(printed)
    sqlite_counts = _counts(tmp_path / "t.db", evidence=False)

    for kind in ("store", "uploads"):
        assert postgres[kind] == sqlite_counts[kind] == expected[kind]
    for edge in ("from", "to"):
        assert datetime.fromisoformat(postgres["window"][edge]) == datetime.fromisoformat(
            sqlite_counts["window"][edge]
        )


def test_the_postgres_check_refuses_a_plan_that_reads_whole_tables():
    """Without the window indexes (scripts/sql/2026-12-history-window-indexes.sql), nothing
    indexes the window."""
    psql = _psql()
    attempts, uploads, store_rows, records, _expected = _dataset()
    _run(psql, _postgres_schema() + _postgres_rows(attempts, uploads, store_rows, records))
    text = SQL.read_text(encoding="utf-8")
    script = _with_window(
        text[text.index("select set_config('history_reconcile.counts'") :], *WINDOW
    )

    refused = _run(psql, script, check=False)

    assert refused.returncode != 0
    assert "history reconciliation refused" in refused.stderr
    assert refused.stdout.strip() in ("", "cleared")


# An index on each column the window and the joins read, as production has them
# (the history table's primary key serves the store join).
WINDOW_INDEXES = ROOT / "scripts" / "sql" / "2026-12-history-window-indexes.sql"


def _json_documents(text):
    """Each JSON value psql printed, in order."""
    decoder, documents, at = json.JSONDecoder(), [], 0
    while True:
        while at < len(text) and text[at].isspace():
            at += 1
        if at >= len(text):
            return documents
        value, at = decoder.raw_decode(text, at)
        documents.append(value)


def test_with_an_index_for_each_read_the_whole_file_counts_what_sqlite_counts(tmp_path):
    psql = _psql()
    attempts, uploads, store_rows, records, expected = _dataset()
    _write_sqlite(tmp_path / "t.db", attempts, uploads, store_rows, records)
    _run(
        psql,
        _postgres_schema()
        + WINDOW_INDEXES.read_text(encoding="utf-8")
        + _postgres_rows(attempts, uploads, store_rows, records)
        + "\nanalyze;",
    )

    printed = _run(psql, _with_window(SQL.read_text(encoding="utf-8"), *WINDOW)).stdout
    installed, counts = _json_documents(printed)

    assert installed["scan_attempts_table"] and installed["scan_records_table"]
    assert installed["scan_results_scanned_at_type"] == "timestamp with time zone"
    assert counts["store"] == expected["store"] == _counts(tmp_path / "t.db")["store"]
    assert counts["uploads"] == expected["uploads"]


def _plan_checks():
    return re.findall(r"jsonb_path_exists\(plan, '(.*?)'\)", SQL.read_text(encoding="utf-8"), re.S)


def _refused(psql, plan):
    checks = " or ".join(
        f"jsonb_path_exists({_sql_literal(json.dumps(plan))}::jsonb, {_sql_literal(path)})"
        for path in _plan_checks()
    )
    return _run(psql, f"select {checks};").stdout.strip() == "t"


def _scan(node, relation, **extra):
    return {"Node Type": node, "Relation Name": relation, **extra}


def test_the_plan_check_accepts_only_reads_through_an_index_condition():
    psql = _psql()
    assert len(_plan_checks()) == 2
    indexed = [
        {
            "Plan": {
                "Node Type": "Nested Loop",
                "Plans": [
                    _scan(
                        "Index Scan", "scan_attempts", **{"Index Cond": "(lease_expires_at >= $1)"}
                    ),
                    _scan(
                        "Index Scan", "scan_records", **{"Index Cond": "(scan_id = t.attempt_id)"}
                    ),
                    {
                        "Node Type": "Bitmap Heap Scan",
                        "Relation Name": "scan_results",
                        "Plans": [
                            {"Node Type": "Bitmap Index Scan", "Index Cond": "(scanned_at >= $1)"}
                        ],
                    },
                ],
            }
        }
    ]
    assert not _refused(psql, indexed)
    whole_table = json.loads(json.dumps(indexed))
    whole_table[0]["Plan"]["Plans"][0] = _scan("Seq Scan", "scan_attempts")
    assert _refused(psql, whole_table)
    whole_index = json.loads(json.dumps(indexed))
    whole_index[0]["Plan"]["Plans"][1] = _scan("Index Scan", "scan_records")
    assert _refused(psql, whole_index)
    whole_bitmap = json.loads(json.dumps(indexed))
    whole_bitmap[0]["Plan"]["Plans"][2]["Plans"][0].pop("Index Cond")
    assert _refused(psql, whole_bitmap)
