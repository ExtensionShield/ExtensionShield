"""Scans are appended, never replaced, and one ordered pointer names the current report."""

import json
import threading
from datetime import datetime, timedelta, timezone

import pytest

from extension_shield.api.database import Database
from extension_shield.api.scan_history import (
    POINTER_ADVANCED,
    POINTER_BELOW_ALLOW_FLOOR,
    POINTER_KEPT_NEWER,
    POINTER_NOT_COMPLETED,
    SqliteScanHistory,
    build_allow_floor,
    subject_for,
)
from extension_shield.governance.decision_refresh import DECISION_VERSION
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION

EXT = "abcdefghijklmnopabcdefghijklmnop"
T0 = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def _result(
    verdict="NEEDS_REVIEW",
    *,
    score=65,
    ext=EXT,
    decision_version=DECISION_VERSION,
    coverage_version=CODE_INVENTORY_VERSION,
    version="1.0.0",
    status="completed",
    source="webstore",
    user_id=None,
):
    return {
        "extension_id": ext,
        "extension_name": "Fixture",
        "status": status,
        "timestamp": T0.isoformat(),
        "source": source,
        "user_id": user_id,
        "manifest": {"name": "Fixture", "version": version},
        "overall_security_score": score,
        "scoring_v2": {"overall_score": score, "decision": verdict, "scoring_version": "2.3.1"},
        "sast_results": {"coverage": {"inventory_version": coverage_version}},
        "governance_bundle": {
            "decision": {"final_verdict": verdict, "decision_version": decision_version}
        },
    }


def _artifact(digest, *, key_id=None, signature="none"):
    return {
        "artifact_id": f"sha256:{digest}",
        "file_sha256": digest,
        "payload_sha256": digest,
        "container": "crx3" if key_id else "zip",
        "size_bytes": 10,
        "key_id": key_id,
        "signature": signature,
    }


@pytest.fixture
def db(tmp_path):
    return Database(str(tmp_path / "t.db"))


@pytest.fixture
def history(db):
    return db.scan_history


def test_every_scan_is_kept_and_the_latest_is_current(db, history):
    first = db.record_scan(_result("NEEDS_REVIEW"), scan_id="a", started_at=T0)
    second = db.record_scan(
        _result("BLOCK", score=40), scan_id="b", started_at=T0 + timedelta(hours=1)
    )
    assert first["pointer"] == second["pointer"] == POINTER_ADVANCED

    records = history.list_scan_records(f"cws:{EXT}")
    assert [r["scan_id"] for r in records] == ["a", "b"]
    assert [r["verdict"] for r in records] == ["NEEDS_REVIEW", "BLOCK"]

    current = history.get_current_report(f"cws:{EXT}", with_result=True)
    assert current["scan_id"] == "b"
    assert current["result"]["governance_bundle"]["decision"]["final_verdict"] == "BLOCK"


def test_a_scan_that_started_earlier_but_finished_later_does_not_win(db, history):
    # The newer scan is saved first; the older one finishes afterwards.
    db.record_scan(_result("BLOCK"), scan_id="new", started_at=T0 + timedelta(minutes=5))
    late = db.record_scan(_result("NEEDS_REVIEW"), scan_id="old", started_at=T0)
    assert late["pointer"] == POINTER_KEPT_NEWER
    assert history.get_current_report(f"cws:{EXT}")["scan_id"] == "new"
    assert len(history.list_scan_records(f"cws:{EXT}")) == 2


@pytest.mark.parametrize("first", ["old", "new"])
def test_two_scans_leave_the_same_pointer_in_either_finishing_order(db, history, first):
    scans = {
        "old": (_result("NEEDS_REVIEW"), T0),
        "new": (_result("BLOCK"), T0 + timedelta(seconds=1)),
    }
    for name in (first, "new" if first == "old" else "old"):
        result, started = scans[name]
        db.record_scan(result, scan_id=name, started_at=started)
    assert history.get_current_report(f"cws:{EXT}")["scan_id"] == "new"


def test_concurrent_scans_all_land_and_the_latest_start_is_current(db, history):
    errors = []

    def scan(i):
        try:
            history.record_scan(
                _result("NEEDS_REVIEW", score=50 + i),
                scan_id=f"s{i:02d}",
                started_at=T0 + timedelta(seconds=i),
            )
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=scan, args=(i,)) for i in range(20)]
    for thread in reversed(threads):
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert len(history.list_scan_records(f"cws:{EXT}")) == 20
    assert history.get_current_report(f"cws:{EXT}")["scan_id"] == "s19"


def test_a_scan_id_cannot_be_written_twice(db, history):
    history.record_scan(_result(), scan_id="a", started_at=T0)
    with pytest.raises(Exception):
        history.record_scan(_result("BLOCK"), scan_id="a", started_at=T0)
    # The database wrapper swallows it: the report itself is already saved.
    assert db.record_scan(_result("BLOCK"), scan_id="a", started_at=T0) is None
    assert history.list_scan_records(f"cws:{EXT}")[0]["verdict"] == "NEEDS_REVIEW"


def test_a_failed_scan_is_recorded_but_never_current(db, history):
    db.record_scan(_result("NEEDS_REVIEW"), scan_id="good", started_at=T0)
    failed = db.record_scan(
        _result(None, status="failed"), scan_id="bad", started_at=T0 + timedelta(hours=1)
    )
    assert failed["pointer"] == POINTER_NOT_COMPLETED
    assert history.get_current_report(f"cws:{EXT}")["scan_id"] == "good"


# -- allow floor -------------------------------------------------------------


def test_this_build_sets_the_floor_on_startup(history):
    assert history.get_allow_floor() == build_allow_floor()


def test_the_floor_only_rises(history):
    # Counted from this build's own floor, so the test holds when that moves.
    higher, highest = CODE_INVENTORY_VERSION + 1, CODE_INVENTORY_VERSION + 2
    history.raise_allow_floor("2.3.0", higher)
    assert history.raise_allow_floor("2.2.0", 2) == ("2.3.0", higher)
    assert history.raise_allow_floor("2.2.9", highest) == ("2.3.0", highest)
    assert history.raise_allow_floor("2.10.0", 1) == ("2.10.0", highest)
    assert history.get_allow_floor() == ("2.10.0", highest)


def test_reopening_the_database_with_an_older_build_keeps_the_floor(tmp_path, monkeypatch):
    path = str(tmp_path / "t.db")
    Database(path).scan_history.raise_allow_floor("9.0.0", 9)
    # Database() asks for this build's (lower) floor again on startup.
    assert Database(path).scan_history.get_allow_floor() == ("9.0.0", 9)


def test_rollback_build_cannot_make_a_withdrawn_allow_current(db, history):
    """A newer build withdrew ALLOWs below coverage v+1. An older build then scans."""
    newer = CODE_INVENTORY_VERSION + 1
    db.record_scan(
        _result("NEEDS_REVIEW", coverage_version=newer), scan_id="newer-build", started_at=T0
    )
    history.raise_allow_floor(DECISION_VERSION, newer)

    # The rollback build still stamps the old coverage version and says ALLOW.
    rolled_back = db.record_scan(
        _result("ALLOW", score=98), scan_id="rollback", started_at=T0 + timedelta(days=1)
    )
    assert rolled_back["pointer"] == POINTER_BELOW_ALLOW_FLOOR
    assert history.get_current_report(f"cws:{EXT}")["scan_id"] == "newer-build"
    # It is still on record.
    assert [r["scan_id"] for r in history.list_scan_records(f"cws:{EXT}")] == [
        "newer-build",
        "rollback",
    ]
    # Its non-ALLOW verdicts are unaffected.
    blocked = db.record_scan(
        _result("BLOCK"), scan_id="rollback-block", started_at=T0 + timedelta(days=2)
    )
    assert blocked["pointer"] == POINTER_ADVANCED


@pytest.mark.parametrize(
    "decision_version, coverage_version",
    [("2.1.9", CODE_INVENTORY_VERSION), (DECISION_VERSION, None), (None, CODE_INVENTORY_VERSION)],
)
def test_allow_without_the_required_versions_is_never_current(
    db, history, decision_version, coverage_version
):
    outcome = db.record_scan(
        _result("ALLOW", decision_version=decision_version, coverage_version=coverage_version),
        scan_id="a",
        started_at=T0,
    )
    assert outcome["pointer"] == POINTER_BELOW_ALLOW_FLOOR
    assert history.get_current_report(f"cws:{EXT}") is None


def test_an_allow_already_current_is_marked_withdrawn_when_the_floor_rises(db, history):
    db.record_scan(_result("ALLOW", score=98), scan_id="a", started_at=T0)
    assert history.get_current_report(f"cws:{EXT}")["allow_valid"] is True
    history.raise_allow_floor(DECISION_VERSION, CODE_INVENTORY_VERSION + 1)
    current = history.get_current_report(f"cws:{EXT}")
    assert current["verdict"] == "ALLOW" and current["allow_valid"] is False


# -- subjects and artifacts --------------------------------------------------


def test_uploads_never_share_a_pointer_with_the_store_or_each_other(db, history):
    store = _result("BLOCK")
    upload_a = _result("ALLOW", source="upload", user_id="u1", ext="upload-1")
    upload_b = _result("NEEDS_REVIEW", source="upload", user_id="u1", ext="upload-2")
    other_user = _result("NEEDS_REVIEW", source="upload", user_id="u2", ext="upload-3")

    db.record_scan(store, scan_id="s", started_at=T0)
    db.record_scan(upload_a, scan_id="a", started_at=T0, artifact=_artifact("aa"))
    db.record_scan(upload_b, scan_id="b", started_at=T0, artifact=_artifact("bb"))
    db.record_scan(other_user, scan_id="c", started_at=T0, artifact=_artifact("aa"))

    subjects = {
        subject_for(store, None),
        subject_for(upload_a, _artifact("aa")),
        subject_for(upload_b, _artifact("bb")),
        subject_for(other_user, _artifact("aa")),
    }
    assert len(subjects) == 4
    assert history.get_current_report(f"cws:{EXT}")["scan_id"] == "s"
    assert history.get_current_report("upload:u1:aa")["scan_id"] == "a"
    assert history.get_current_report("upload:u2:aa")["scan_id"] == "c"


def test_an_upload_is_about_the_bytes_intake_named(db, history):
    named = {"subject_id": "sha256:cc", "sha256": "cc", "size_bytes": 10, "source": "upload"}
    upload = {**_result("ALLOW", source="upload", user_id="u1", ext="upload-1"), "intake": named}

    # The intake hash names the subject, with or without what was read from the package.
    assert subject_for(upload, None) == "upload:u1:cc"
    assert subject_for(upload, _artifact("cc")) == "upload:u1:cc"
    # A scan stored before intake named its bytes keeps the subject it had.
    del upload["intake"]
    assert subject_for(upload, _artifact("aa")) == "upload:u1:aa"
    assert subject_for(upload, None) == "upload:u1:upload-1"

    upload["intake"] = named
    db.record_scan(upload, scan_id="a", started_at=T0, artifact=None)
    assert history.get_current_report("upload:u1:cc")["scan_id"] == "a"


def test_artifact_is_stored_once_with_its_hashes(db, history):
    artifact = _artifact("f" * 64, key_id=EXT, signature="verified")
    db.record_scan(_result(), scan_id="a", started_at=T0, artifact=artifact)
    db.record_scan(_result(), scan_id="b", started_at=T0 + timedelta(hours=1), artifact=artifact)
    stored = history.get_artifact(artifact["artifact_id"])
    assert stored["file_sha256"] == "f" * 64
    assert stored["key_id"] == EXT and stored["version"] == "1.0.0"
    assert [r["artifact_id"] for r in history.list_scan_records(f"cws:{EXT}")] == [
        artifact["artifact_id"]
    ] * 2


def test_parent_link_needs_a_verified_signature_and_the_same_key(db, history):
    v1 = _artifact("1" * 64, key_id=EXT, signature="verified")
    v2 = _artifact("2" * 64, key_id=EXT, signature="verified")
    v3 = _artifact("3" * 64, key_id=EXT, signature="verified")
    forged = _artifact("4" * 64, key_id=EXT, signature="invalid")
    upload = _artifact("5" * 64)
    other_key = _artifact("6" * 64, key_id="p" * 32, signature="verified")

    def scan(name, artifact, version, **kwargs):
        db.record_scan(
            _result(version=version, **kwargs), scan_id=name, started_at=T0, artifact=artifact
        )

    scan("v1", v1, "1.0.0")
    scan("v3", v3, "1.10.0")
    scan("v2", v2, "1.2.0")  # scanned out of order
    scan("forged", forged, "2.0.0")
    scan("upload", upload, "3.0.0", source="upload", user_id="u1", ext="upload-1")
    scan("other", other_key, "9.0.0", ext="p" * 32)

    def parent(artifact):
        return history.get_artifact(artifact["artifact_id"])["parent_artifact_id"]

    assert parent(v1) is None
    assert parent(v3) == v1["artifact_id"]  # 1.10.0 is after 1.0.0, not before 1.2.0
    assert parent(v2) == v1["artifact_id"]
    assert parent(forged) is None
    assert parent(upload) is None
    assert parent(other_key) is None


# -- comparison with the legacy row ------------------------------------------


def test_pointer_and_legacy_row_agree_after_a_normal_scan(db, history):
    result = _result("NEEDS_REVIEW", score=65)
    assert db.save_scan_result(result)
    db.record_scan(result, scan_id="a", started_at=T0)
    assert history.pointer_mismatches() == []


def test_mismatch_is_reported_when_the_legacy_row_was_overwritten_by_an_older_scan(db, history):
    new = _result("BLOCK", score=40)
    old = _result("NEEDS_REVIEW", score=65)
    db.save_scan_result(new)
    db.record_scan(new, scan_id="new", started_at=T0 + timedelta(minutes=5))
    # The older scan finishes last. scan_results takes it; the pointer does not.
    db.save_scan_result(old)
    db.record_scan(old, scan_id="old", started_at=T0)

    [mismatch] = history.pointer_mismatches()
    assert mismatch["reason"] == "verdict"
    assert mismatch["pointer"]["verdict"] == "BLOCK"
    assert mismatch["legacy"]["verdict"] == "NEEDS_REVIEW"


def test_a_different_score_is_not_a_mismatch(db, history):
    """Phase 7.4: scan records store no score, so only the verdict is compared."""
    db.save_scan_result(_result("NEEDS_REVIEW", score=12))
    db.record_scan(_result("NEEDS_REVIEW", score=90), scan_id="a", started_at=T0)
    assert history.pointer_mismatches() == []


def test_scan_records_store_no_score_or_scoring_version(db, history):
    """Phase 7.4: the columns stay as history; new rows leave them empty and keep
    the verdict and the versions."""
    db.record_scan(_result("BLOCK", score=40), scan_id="a", started_at=T0)
    [record] = history.list_scan_records(f"cws:{EXT}")
    assert record["score"] is None and record["scoring_version"] is None
    assert record["verdict"] == "BLOCK"
    assert record["decision_version"] == DECISION_VERSION
    assert record["coverage_version"] == CODE_INVENTORY_VERSION
    assert record["pointer_outcome"] == POINTER_ADVANCED


def test_history_tables_are_separate_from_scan_results(db, history):
    result = _result("NEEDS_REVIEW")
    db.save_scan_result(result)
    db.record_scan(result, scan_id="a", started_at=T0)
    db.delete_scan_result(EXT)
    assert db.get_scan_result(EXT) is None
    assert len(history.list_scan_records(f"cws:{EXT}")) == 1


def test_schema_can_be_created_twice(tmp_path):
    history = SqliteScanHistory(str(tmp_path / "x.db"))
    history.init_schema()
    history.init_schema()
    assert history.get_allow_floor() is None


# -- Supabase backend --------------------------------------------------------


class _FakeRpc:
    def __init__(self, client, name, params):
        self.client, self.name, self.params = client, name, params

    def execute(self):
        self.client.calls.append((self.name, self.params))
        if self.client.missing:
            raise RuntimeError("PGRST202: function not found")

        class _Resp:
            data = {"scan_id": self.params.get("p", {}).get("scan_id"), "pointer": "advanced"}

        return _Resp()


class _FakeClient:
    def __init__(self, missing=False):
        self.calls, self.missing = [], missing

    def rpc(self, name, params):
        return _FakeRpc(self, name, params)


def _supabase(missing=False):
    from extension_shield.api.database import SupabaseDatabase

    backend = SupabaseDatabase.__new__(SupabaseDatabase)
    backend.client = _FakeClient(missing)
    return backend


def test_supabase_sends_one_record_scan_call_with_the_same_fields():
    backend = _supabase()
    artifact = _artifact("a" * 64, key_id=EXT, signature="verified")
    outcome = backend.record_scan(
        _result("NEEDS_REVIEW"), scan_id="a", started_at=T0, artifact=artifact
    )
    assert outcome == {"scan_id": "a", "pointer": "advanced"}
    floor_call, (name, params) = backend.client.calls
    assert floor_call[0] == "raise_allow_floor"
    payload = params["p"]
    assert name == "record_scan"
    assert payload["subject"] == f"cws:{EXT}"
    assert payload["order_key"] == "2026-12-01T12:00:00.000000Z|a"
    assert payload["verdict"] == "NEEDS_REVIEW"
    assert payload["decision_version"] == DECISION_VERSION
    assert payload["coverage_version"] == CODE_INVENTORY_VERSION
    assert payload["artifact"]["artifact_id"] == artifact["artifact_id"]
    assert payload["artifact_version"] == "1.0.0"
    assert payload["result"]["extension_id"] == EXT
    # Phase 7.4: no score is written. The keys stay, null, so the SQL function's
    # `(p ->> 'score')::integer` reads NULL.
    assert "score" in payload and payload["score"] is None
    assert "scoring_version" in payload and payload["scoring_version"] is None
    sent = json.loads(json.dumps(params))["p"]
    assert sent["score"] is None and sent["scoring_version"] is None


def test_supabase_asks_for_this_builds_floor_once():
    backend = _supabase()
    backend.record_scan(_result(), scan_id="a", started_at=T0)
    backend.record_scan(_result(), scan_id="b", started_at=T0)
    decision_version, coverage_version = build_allow_floor()
    assert [name for name, _ in backend.client.calls] == [
        "raise_allow_floor",
        "record_scan",
        "record_scan",
    ]
    assert backend.client.calls[:1] == [
        (
            "raise_allow_floor",
            {"p_decision_version": decision_version, "p_coverage_version": coverage_version},
        )
    ]


def test_supabase_without_the_tables_records_nothing_and_does_not_raise():
    backend = _supabase(missing=True)
    assert backend.record_scan(_result(), scan_id="a", started_at=T0) is None


# -- Supabase backend: a lost write is a warning ------------------------------

# Values a failing call could carry in its message. None may reach a log line.
MARKERS = (
    "scan-marker-7f3a",
    "nopabcdefghijklmnopabcdefghijklm",
    "/srv/storage/marker-upload.zip",
    "user-marker-91c2",
)


class _FailingClient:
    """Fails the named calls with a message that holds every marker, and answers the rest."""

    def __init__(self, *failing):
        self.failing, self.calls = set(failing), []

    def rpc(self, name, params):
        client = self

        class _Call:
            def execute(self):
                client.calls.append(name)
                if name in client.failing:
                    raise RuntimeError("write refused for " + " ".join(MARKERS))

                class _Resp:
                    data = {"scan_id": params.get("p", {}).get("scan_id"), "pointer": "advanced"}

                return _Resp()

        return _Call()


def _failing_backend(*failing):
    from extension_shield.api.database import SupabaseDatabase

    backend = SupabaseDatabase.__new__(SupabaseDatabase)
    backend.client = _FailingClient(*failing)
    return backend


def _marked_result():
    result = _result(ext=MARKERS[1], source="upload", user_id=MARKERS[3])
    result["url"] = MARKERS[2]
    return result


def _warnings(caplog):
    return [
        record
        for record in caplog.records
        if record.name == "extension_shield.api.database" and record.levelname == "WARNING"
    ]


def _assert_fixed(record, reason):
    text = record.getMessage()
    assert text == f"Scan history write failed ({reason}): RuntimeError"
    assert record.exc_info is None and record.exc_text is None
    assert not any(marker in text for marker in MARKERS)


def test_supabase_a_failed_history_write_is_one_warning_with_its_type_only(caplog):
    backend = _failing_backend("record_scan")
    with caplog.at_level("DEBUG", logger="extension_shield.api.database"):
        outcome = backend.record_scan(_marked_result(), scan_id=MARKERS[0], started_at=T0)
    assert outcome is None
    [warning] = _warnings(caplog)
    _assert_fixed(warning, "history_write_failed")
    assert not any(marker in record.getMessage() for record in caplog.records for marker in MARKERS)
    assert backend.client.calls == ["raise_allow_floor", "record_scan"]


def test_supabase_a_failed_floor_request_is_a_warning_and_the_scan_is_still_recorded(caplog):
    backend = _failing_backend("raise_allow_floor")
    with caplog.at_level("DEBUG", logger="extension_shield.api.database"):
        outcome = backend.record_scan(_marked_result(), scan_id=MARKERS[0], started_at=T0)
        backend.record_scan(_marked_result(), scan_id="b", started_at=T0)
    assert outcome == {"scan_id": MARKERS[0], "pointer": "advanced"}
    warnings = _warnings(caplog)
    assert len(warnings) == 2
    for warning in warnings:
        _assert_fixed(warning, "allow_floor_write_failed")
    # The floor is asked for again with the next scan, until it is set.
    assert backend.client.calls == [
        "raise_allow_floor",
        "record_scan",
        "raise_allow_floor",
        "record_scan",
    ]


def test_supabase_without_the_tables_each_lost_write_is_a_warning(caplog):
    backend = _failing_backend("raise_allow_floor", "record_scan")
    with caplog.at_level("DEBUG", logger="extension_shield.api.database"):
        assert backend.record_scan(_marked_result(), scan_id=MARKERS[0], started_at=T0) is None
    reasons = [record.getMessage() for record in _warnings(caplog)]
    assert reasons == [
        "Scan history write failed (allow_floor_write_failed): RuntimeError",
        "Scan history write failed (history_write_failed): RuntimeError",
    ]


def test_supabase_a_written_scan_logs_no_warning(caplog):
    backend = _failing_backend()
    with caplog.at_level("DEBUG", logger="extension_shield.api.database"):
        backend.record_scan(_marked_result(), scan_id=MARKERS[0], started_at=T0)
    assert _warnings(caplog) == []
