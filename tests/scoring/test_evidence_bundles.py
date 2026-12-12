"""Frozen evidence bundles replay to the decision the workflow stored."""

import copy
import gzip
import json
import socket

import pytest

from extension_shield.workflow.governance_nodes import governance_node
from scripts.scoring import evidence_bundles as eb

STORE = "https://chromewebstore.google.com/detail/_/abcdefghijklmnopabcdefghijklmnop"


def _state(manifest_extra=None, permissions=("storage", "tabs")):
    manifest = {
        "name": "Bundle Test",
        "version": "1.0.0",
        "manifest_version": 3,
        "permissions": list(permissions),
        "background": {"service_worker": "background.js"},
        **(manifest_extra or {}),
    }
    return {
        "workflow_id": "abcdefghijklmnopabcdefghijklmnop",
        "chrome_extension_path": STORE,
        "manifest_data": manifest,
        "analysis_results": {
            "permissions_analysis": {"permissions": list(permissions), "permissions_details": {}},
            "javascript_analysis": {
                "sast_findings": {
                    "background.js": [
                        {
                            "check_id": "eval-usage",
                            "path": "background.js",
                            "start": {"line": 10},
                            "extra": {"severity": "ERROR"},
                        }
                    ]
                },
                "total_findings": 1,
            },
            "entropy_analysis": {},
        },
        "extension_metadata": {"title": "Bundle Test", "description": "A test extension."},
        "extracted_files": ["manifest.json", "background.js"],
        "extension_dir": "/tmp/bundle_test",
    }


def _record(state):
    update = governance_node(state).update
    assert update["governance_bundle"] is not None
    # A capture stores the bundle as JSON; replay must work from that form.
    return json.loads(
        json.dumps(
            {
                "bundle_format": eb.BUNDLE_FORMAT,
                "extension_id": state["workflow_id"],
                "manifest": state["manifest_data"],
                "governance_bundle": update["governance_bundle"],
                "shadow_decisions": update["shadow_decisions"],
            },
            default=str,
        )
    )


REVIEW_STATE = _state()
BLOCK_STATE = _state(
    manifest_extra={"externally_connectable": {"matches": ["<all_urls>"]}},
    permissions=("storage", "nativeMessaging"),
)


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_replay_reproduces_the_stored_decision(state):
    record = _record(state)
    replayed = eb.replay_record(record)
    assert eb.compare(eb.stored_view(record), replayed) == []
    assert (
        replayed["decision"]["final_verdict"]
        == record["governance_bundle"]["decision"]["final_verdict"]
    )


def test_block_case_blocks():
    record = _record(BLOCK_STATE)
    assert record["governance_bundle"]["decision"]["final_verdict"] == "BLOCK"


def test_replay_is_deterministic():
    record = _record(REVIEW_STATE)
    first, second = eb.replay_record(record), eb.replay_record(record)
    assert eb.canonical(eb._normalise(first)) == eb.canonical(eb._normalise(second))


@pytest.mark.parametrize(
    "path, value",
    [
        (("governance_bundle", "decision", "final_verdict"), "ALLOW"),
        (("governance_bundle", "scoring_v2", "coverage_review_reasons"), ["Changed"]),
        (("shadow_decisions", "models", "decision_table", "verdict"), "BLOCK"),
    ],
)
def test_a_changed_stored_value_is_reported(path, value):
    record = _record(REVIEW_STATE)
    tampered = copy.deepcopy(record)
    target = tampered
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    assert eb.compare(eb.stored_view(tampered), eb.replay_record(record))


def test_a_stored_score_is_not_compared():
    """The score was removed in phase 7.6: a bundle that stores one still replays."""
    record = _record(REVIEW_STATE)
    stored = copy.deepcopy(record)
    stored["governance_bundle"]["scoring_v2"]["overall_score"] = 100
    assert eb.compare(eb.stored_view(stored), eb.replay_record(record)) == []


def test_a_signal_pack_that_does_not_round_trip_is_refused():
    record = _record(REVIEW_STATE)
    record["governance_bundle"]["signal_pack"]["unexpected"] = 1
    with pytest.raises(ValueError):
        eb.replay_record(record)


def test_replay_of_a_folder(tmp_path):
    eb.write_gz_json(tmp_path / "a.json.gz", _record(REVIEW_STATE))
    eb.write_gz_json(tmp_path / "b.json.gz", _record(BLOCK_STATE))
    eb.write_gz_json(
        tmp_path / "c.json.gz", {"governance_bundle": None, "workflow_error": "refused"}
    )
    report = eb.replay(tmp_path)
    assert report["counts"] == {"match": 2, "not_replayable": 1}
    assert report["network_attempts"] == []


def test_no_network_refuses_and_records():
    attempts = []
    with eb.no_network(attempts):
        with pytest.raises(OSError):
            socket.create_connection(("example.com", 443))
        with pytest.raises(OSError):
            socket.getaddrinfo("example.com", 443)
    assert attempts == ["connect:('example.com', 443)", "lookup:example.com"]


def test_recorded_store_serves_saved_page_and_a_copy_of_the_package(tmp_path):
    from extension_shield.core.extension_downloader import ExtensionDownloader
    from extension_shield.core.extension_metadata import ExtensionMetadata

    package = tmp_path / "pkg.zip"
    package.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    work = tmp_path / "work"
    work.mkdir()
    with eb.recorded_store(package, "<html><h1>Saved</h1></html>", work):
        assert ExtensionMetadata(extension_url=STORE).fetch_metadata()["title"] == "Saved"
        downloaded = ExtensionDownloader().download_extension(STORE)
    assert downloaded["file_path"] != str(package)
    assert open(downloaded["file_path"], "rb").read() == package.read_bytes()


def test_saved_listing_must_match_its_hash(tmp_path):
    with gzip.open(tmp_path / "x.html.gz", "wb") as handle:
        handle.write(b"<html></html>")
    index = {
        "abcdefghijklmnopabcdefghijklmnop": {
            "status": "captured",
            "file": "x.html.gz",
            "html_sha256": "0" * 64,
        }
    }
    (tmp_path / eb.LISTINGS_INDEX).write_text(json.dumps(index))
    with pytest.raises(ValueError):
        eb.load_listing(tmp_path, "abcdefghijklmnopabcdefghijklmnop")
    assert (
        eb.load_listing(tmp_path, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")[1]["status"]
        == "not_attempted"
    )
    assert eb.load_listing(None, "abcdefghijklmnopabcdefghijklmnop")[1]["status"] == "not_attempted"


def test_verify_finds_a_changed_bundle(tmp_path):
    eb.write_gz_json(tmp_path / "a.json.gz", {"x": 1})
    manifest = {"bundles": {"a.json.gz": {"sha256": eb.sha256_file(tmp_path / "a.json.gz")}}}
    (tmp_path / eb.MANIFEST_FILE).write_text(json.dumps(manifest))
    assert eb.verify(tmp_path) == []
    eb.write_gz_json(tmp_path / "a.json.gz", {"x": 2})
    eb.write_gz_json(tmp_path / "b.json.gz", {"x": 3})
    assert eb.verify(tmp_path) == ["changed a.json.gz", "unlisted b.json.gz"]


def test_census_counts_rederivable_reports(tmp_path):
    record = _record(REVIEW_STATE)
    rows = [
        {
            "extension_id": "a",
            "summary": json.dumps({"governance_bundle": record["governance_bundle"]}),
            "manifest": json.dumps(record["manifest"]),
        },
        {
            "extension_id": "b",
            "summary": json.dumps({"governance_bundle": {"decision": {}}}),
            "manifest": None,
        },
        {"extension_id": "c", "summary": "not json", "manifest": None},
    ]
    export = tmp_path / "rows.jsonl"
    export.write_text("\n".join(json.dumps(r) for r in rows))
    result = eb.census(export)
    assert result["totals"] == {"rows": 3, "with_bundle": 2, "with_inputs": 1, "replayed": 1}
    version = record["governance_bundle"]["decision"]["decision_version"]
    assert result["by_decision_version"][version] == {"rows": 1, "replayed": 1, "same_verdict": 1}
    assert result["missing_inputs"]["signal_pack"] == 1


# -- phase 2: the decision table on a bundle set ----------------------------------


def test_a_bundle_from_an_older_practice_build_still_replays():
    """Stored practice results from 0.1.0 compare on the models both versions have."""
    record = _record(REVIEW_STATE)
    old = record["shadow_decisions"]
    old["shadow_version"] = "0.1.0"
    old["models"]["rule_table"] = old["models"].pop("decision_table")
    assert eb.compare(eb.stored_view(record), eb.replay_record(record)) == []
    # A model the newer build retired is not compared.
    old["models"]["local_only"] = {"verdict": "BLOCK"}
    assert eb.compare(eb.stored_view(record), eb.replay_record(record)) == []
    old["models"]["current"]["verdict"] = "BLOCK"
    assert eb.compare(eb.stored_view(record), eb.replay_record(record)) == [
        "shadow.models.current"
    ]


def test_table_check_on_a_folder(tmp_path):
    eb.write_gz_json(tmp_path / "a.json.gz", _record(REVIEW_STATE))
    eb.write_gz_json(tmp_path / "b.json.gz", _record(BLOCK_STATE))
    eb.write_gz_json(tmp_path / "c.json.gz", {"governance_bundle": None})
    report = eb.table_check(tmp_path)
    assert all(report["criteria"].values()), report["criteria"]
    assert report["counts"]["transitions"] == {"NEEDS_REVIEW->NEEDS_REVIEW": 1, "BLOCK->BLOCK": 1}
    block = next(r for r in report["bundles"] if r["bundle"] == "b.json.gz")
    assert block["row"] == "R3" and block["cause"] == "rule_or_gate"
    assert block["rests_on_grant"] and block["deciding"][0].startswith("privileged_bridge#")


def test_serve_check_on_a_folder(tmp_path):
    eb.write_gz_json(tmp_path / "a.json.gz", _record(REVIEW_STATE))
    eb.write_gz_json(tmp_path / "b.json.gz", _record(BLOCK_STATE))
    eb.write_gz_json(tmp_path / "c.json.gz", {"governance_bundle": None})
    report = eb.serve_check(tmp_path)
    assert all(report["criteria"].values()), report["failures"]
    assert report["counts"] == {"bundles": 3, "checked": 2, "not_replayable": 1}


def test_serve_check_reports_a_record_on_a_list_read(tmp_path, monkeypatch):
    from extension_shield.api import payload_helpers

    eb.write_gz_json(tmp_path / "a.json.gz", _record(REVIEW_STATE))
    replay = payload_helpers.replay_scan_decision
    monkeypatch.setattr(
        payload_helpers,
        "replay_scan_decision",
        lambda payload, **kwargs: replay(payload, **{**kwargs, "table": True}),
    )
    monkeypatch.setattr(
        payload_helpers,
        "_project_independent_replay",
        lambda payload, detail=False, inner=payload_helpers._project_independent_replay: inner(
            payload, True
        ),
    )
    report = eb.serve_check(tmp_path)
    assert report["criteria"]["list_has_no_record"] is False
    assert len(report["failures"]) == 1


def test_table_check_reports_a_difference_where_a_gate_decided(tmp_path, monkeypatch):
    from extension_shield.scoring import decision_table

    eb.write_gz_json(tmp_path / "b.json.gz", _record(BLOCK_STATE))
    claims = copy.deepcopy(decision_table.POLICY["claims"])
    claims["privileged_bridge"].pop("grant")
    monkeypatch.setitem(decision_table.POLICY, "claims", claims)
    report = eb.table_check(tmp_path)
    assert report["criteria"]["2_same_where_rule_gate_or_coverage_decided"] is False
    assert report["differences"][0]["outcome"] == "differs where it must not"


@pytest.mark.parametrize(
    "authority, verdict, warn, cause",
    [
        ("hard_gate", "BLOCK", False, "rule_or_gate"),
        ("score_threshold", "NEEDS_REVIEW", True, "rule_or_gate"),
        ("score_threshold", "NEEDS_REVIEW", False, "threshold"),
        ("score_threshold", "BLOCK", False, "threshold"),
        ("low_confidence", "NEEDS_REVIEW", False, "low_confidence"),
        ("insufficient_data", "NEEDS_REVIEW", False, "coverage"),
        ("score_pass", "ALLOW", False, "threshold"),
        ("table_violation", "BLOCK", False, "rule_or_gate"),
        ("table_concern", "NEEDS_REVIEW", False, "rule_or_gate"),
        ("table_coverage", "NEEDS_REVIEW", False, "coverage"),
        ("table_pass", "ALLOW", False, "threshold"),
    ],
)
def test_live_cause(authority, verdict, warn, cause):
    stored = {"final_authority": authority, "final_verdict": verdict}
    replayed = {
        "scoring": {
            "gate_results": [{"triggered": warn, "decision": "WARN"}],
            "coverage_review_reasons": [],
        },
        "rules": [],
    }
    assert eb.live_cause(stored, replayed) == cause
