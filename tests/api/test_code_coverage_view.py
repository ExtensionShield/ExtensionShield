"""The API says whether saved coverage counts today; clients only display it."""

import copy
import json
from pathlib import Path

import pytest

from extension_shield.api import payload_helpers

from extension_shield.api.payload_helpers import code_coverage_view, upgrade_legacy_payload
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION
from tests.workflow.test_commercial_provider_removal import (  # noqa: F401  (mode is a fixture)
    decision, mode, saved_report,
)


def _served(report, mode):
    mode("cloud")
    return upgrade_legacy_payload(copy.deepcopy(report), report.get("extension_id", "x"))


def _sast(report):
    return report["governance_bundle"]["signal_pack"]["sast"]


def test_fresh_allow_is_served_as_complete_and_current(monkeypatch, mode):
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    served = _served(report, mode)
    assert decision(served)["final_verdict"] == "ALLOW"
    assert served["code_coverage"] == {
        "status": "complete",
        "current": True,
        "recorded_state": "complete",
        "inventory_version": CODE_INVENTORY_VERSION,
        "required_inventory_version": CODE_INVENTORY_VERSION,
        "code_files": _sast(report)["code_files"],
        "unanalyzed_files": 0,
    }


def test_allow_saved_under_the_previous_inventory_replays_to_review(monkeypatch, mode):
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    _sast(report)["coverage_version"] = CODE_INVENTORY_VERSION - 1
    served = _served(report, mode)
    assert decision(served)["final_verdict"] == "NEEDS_REVIEW"
    assert any("older code inventory" in reason for reason in decision(served)["final_reasons"])
    coverage = served["code_coverage"]
    assert coverage["status"] == "outdated"
    assert coverage["current"] is False
    assert coverage["inventory_version"] == CODE_INVENTORY_VERSION - 1
    assert coverage["required_inventory_version"] == CODE_INVENTORY_VERSION


def test_an_allow_saved_under_inventory_5_needs_a_rescan(monkeypatch, mode):
    """Inventory 6 reads computed script paths. Coverage recorded before it no longer clears."""
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    _sast(report)["coverage_version"] = 5
    served = _served(report, mode)
    assert decision(served)["final_verdict"] == "NEEDS_REVIEW"
    coverage = served["code_coverage"]
    assert (coverage["status"], coverage["current"]) == ("outdated", False)
    assert coverage["inventory_version"] == 5
    assert coverage["required_inventory_version"] >= 6


@pytest.mark.parametrize("left_out, verdict, status", [
    ([], "ALLOW", "complete"),
    (["content.js"], "NEEDS_REVIEW", "outdated"),
])
def test_a_report_counted_by_older_rules_needs_a_rescan(monkeypatch, mode, left_out, verdict, status):
    """Decision version 2.9.0 takes the count of analyzed scripts from both runs."""
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    _sast(report)["flow_coverage"] = {
        "ran": True, "files": 1, "incomplete": [], "too_large": left_out, "error": None,
    }
    served = _served(report, mode)
    assert decision(served)["final_verdict"] == verdict
    coverage = served["code_coverage"]
    assert (coverage["status"], coverage["current"]) == (status, status == "complete")
    assert any("a rescan is needed" in reason for reason in decision(served)["final_reasons"]) is bool(left_out)


def test_partial_scan_is_served_as_partial(monkeypatch, mode):
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    sast = _sast(report)
    sast.update(coverage_state="partial", code_files=sast["files_scanned"] + 3, unanalyzed_files=3)
    served = _served(report, mode)
    assert decision(served)["final_verdict"] == "NEEDS_REVIEW"
    coverage = served["code_coverage"]
    assert (coverage["status"], coverage["current"]) == ("partial", True)
    assert (coverage["code_files"], coverage["unanalyzed_files"]) == (sast["code_files"], 3)


def test_the_view_is_not_written_into_the_saved_signal_pack(monkeypatch, mode):
    """An extra field there would stop the saved pack from replaying."""
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    served = _served(report, mode)
    assert _sast(served) == _sast(report)
    again = upgrade_legacy_payload(copy.deepcopy(served), "x")
    assert decision(again)["final_verdict"] == "ALLOW"
    assert again["code_coverage"] == served["code_coverage"]


@pytest.mark.parametrize(
    "sast, status, current",
    [
        ({"coverage_state": "complete", "coverage_version": CODE_INVENTORY_VERSION, "scan_error": True}, "failed", True),
        ({"coverage_state": "complete", "coverage_version": None}, "outdated", False),
        ({"coverage_state": "complete", "coverage_version": CODE_INVENTORY_VERSION + 1}, "outdated", False),
        ({"coverage_state": "complete", "coverage_version": True}, "outdated", False),
        ({"coverage_state": "not_analyzed", "coverage_version": CODE_INVENTORY_VERSION}, "not_analyzed", True),
        ({"coverage_state": "no_code", "coverage_version": CODE_INVENTORY_VERSION}, "no_code", True),
        ({"coverage_state": "partial", "coverage_version": CODE_INVENTORY_VERSION,
          "flow_coverage": {"ran": True, "too_large": ["content.js"]}}, "partial", True),
        ({"coverage_state": "complete", "coverage_version": CODE_INVENTORY_VERSION,
          "flow_coverage": {"ran": True, "incomplete": ["content.js"]}}, "complete", True),
        ({}, "not_recorded", False),
        (None, "not_recorded", False),
    ],
)
def test_status_for_other_saved_shapes(sast, status, current):
    view = code_coverage_view({"signal_pack": {"sast": sast}})
    assert (view["status"], view["current"]) == (status, current)


def test_a_missing_bundle_is_not_recorded():
    assert code_coverage_view(None)["status"] == "not_recorded"


# The website tests read these reports. Each one states the inventory version
# it was served under, so the check holds after the version changes again.
WEB_REPORTS = (
    Path(__file__).resolve().parents[2]
    / "web" / "tests" / "fixtures" / "report" / "coverageReports.json"
)


@pytest.mark.parametrize("name", ["fresh_allow", "saved_previous_inventory_allow", "partial"])
def test_web_fixture_is_what_the_api_serves(monkeypatch, name):
    report = json.loads(WEB_REPORTS.read_text())[name]
    stated = report["code_coverage"]
    monkeypatch.setattr(payload_helpers, "CODE_INVENTORY_VERSION", stated["required_inventory_version"])
    assert code_coverage_view(report["governance_bundle"]) == stated
