"""The analyzer step leaves one record per analyzer, and nothing that decides reads them.

Whether the step works, is rate limited or fails, the scan carries exactly one
record for each analyzer in ``analyzer_runs``. The records sit beside the
analyzer results, not inside them, and the governance step stores the same
thing whatever they say.
"""

import copy
import io
import json
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

import extension_shield
from extension_shield.core import analyzer_runs
from extension_shield.core.manifest_reader import read_manifest
from extension_shield.utils.client_errors import ANALYSIS_FAILED_MESSAGE, RATE_LIMITED_MESSAGE
from extension_shield.workflow import nodes
from extension_shield.workflow.governance_nodes import governance_node
from extension_shield.workflow.graph import build_graph
from scripts.scoring import evidence_bundles as eb
from tests.provider_stub import outside_network_refused, sample_package
from tests.scoring.test_evidence_bundles import BLOCK_STATE, REVIEW_STATE

IDS = ["manifest.permissions", "semgrep.bundled", "entropy", "chrome_stats"]
KEYS = ["permissions_analysis", "javascript_analysis", "entropy_analysis", "chromestats_analysis"]
CLOCK = {"created_at", "triggered_at", "timestamp", "extracted_at"}
STATE = {"manifest_data": {}, "extension_metadata": {}}


@pytest.fixture
def unpacked(tmp_path, monkeypatch):
    monkeypatch.delenv("CHROMESTATS_API_KEY", raising=False)
    zipfile.ZipFile(io.BytesIO(sample_package())).extractall(tmp_path)
    return str(tmp_path)


def _step(runner_class, tmp_path):
    with patch.object(nodes, "ExtensionAnalyzer", runner_class):
        return nodes.extension_analyzer_node({**STATE, "extension_dir": str(tmp_path)})


def _raising(exc, runs=None):
    """A runner whose ``analyze`` raises, after writing ``runs`` if any."""
    runner = MagicMock()
    runner.analyze.side_effect = exc
    if runs is not None:
        runner.runs = runs
    return MagicMock(return_value=runner)


def _ids(runs):
    return [run["analyzer_id"] for run in runs]


def test_the_step_returns_the_results_and_one_record_per_analyzer(unpacked):
    command = nodes.extension_analyzer_node(
        {
            "extension_dir": unpacked,
            "manifest_data": read_manifest(unpacked),
            "extension_metadata": {},
        }
    )

    assert command.goto == nodes.PRIVACY_COMPLIANCE_NODE
    assert set(command.update) == {"analysis_results", "analyzer_runs"}
    # The records are beside the results the later steps read, never inside them.
    assert set(command.update["analysis_results"]) == set(KEYS)
    runs = command.update["analyzer_runs"]
    assert _ids(runs) == IDS
    assert [run["outcome"] for run in runs] == ["match", "match", "no_match", "skipped"]


@pytest.mark.parametrize("where", ["while running", "before any analyzer ran"])
def test_a_rate_limited_step_still_writes_one_record_per_analyzer(where, tmp_path):
    limited = RuntimeError("429 rate limit exceeded")
    runner_class = _raising(limited) if where == "while running" else MagicMock(side_effect=limited)

    command = _step(runner_class, tmp_path)

    # The scan goes on with the empty results it has always had on this path.
    assert command.goto == nodes.PRIVACY_COMPLIANCE_NODE
    assert command.update["analysis_results"] == {
        "permissions_analysis": None,
        "permissions_details": None,
        "sast_analysis": None,
        "webstore_analysis": None,
        "error": RATE_LIMITED_MESSAGE,
    }
    runs = command.update["analyzer_runs"]
    assert _ids(runs) == IDS
    for run in runs:
        assert (run["outcome"], run["reason"]) == ("error", "analysis_step_rate_limited")
        assert run["error"] == {"class": "limit", "ended": None}


def test_a_failed_step_fails_the_scan_and_still_writes_its_records(tmp_path):
    command = _step(_raising(RuntimeError("/srv/app/private.py broke")), tmp_path)

    assert command.goto == nodes.CLEANUP_NODE
    assert (command.update["status"], command.update["error"]) == (
        nodes.FAILED,
        ANALYSIS_FAILED_MESSAGE,
    )
    runs = command.update["analyzer_runs"]
    assert _ids(runs) == IDS
    for run in runs:
        assert (run["outcome"], run["reason"]) == ("error", "analysis_step_failed")
        assert run["error"] == {"class": "crash", "ended": None}
    assert "private.py" not in json.dumps(runs)


def test_records_written_before_the_step_failed_are_kept(tmp_path):
    finished = analyzer_runs.describe(
        "entropy_analysis", {"file_results": [], "files_skipped": 0}, seconds=0.2
    )

    command = _step(_raising(RuntimeError("pool broke"), runs=[finished]), tmp_path)

    runs = command.update["analyzer_runs"]
    assert _ids(runs) == IDS
    assert runs[2] is finished
    assert [run["outcome"] for run in runs] == ["error", "error", "no_match", "error"]


def test_a_runner_that_keeps_no_records_still_gets_one_per_analyzer(tmp_path):
    class Silent:
        def __init__(self, **_kwargs):
            pass

        def analyze(self):
            return {key: {} for key in KEYS}

    command = _step(Silent, tmp_path)

    runs = command.update["analyzer_runs"]
    assert _ids(runs) == IDS
    assert {(run["outcome"], run["reason"]) for run in runs} == {("not_attempted", "no_record")}


def test_a_whole_scan_carries_the_records_to_its_end(tmp_path, monkeypatch):
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    monkeypatch.delenv("CHROMESTATS_API_KEY", raising=False)
    package = tmp_path / "sample.zip"
    package.write_bytes(sample_package())

    with outside_network_refused() as attempts:
        final = build_graph().invoke(eb.initial_state("sample", str(package), "upload"))

    assert attempts == []
    assert final["status"] == "completed" and final["governance_verdict"]
    assert _ids(final["analyzer_runs"]) == IDS
    assert "analyzer_runs" not in final["analysis_results"]
    assert "analyzer_runs" not in json.dumps(final["governance_bundle"], default=str)


def test_a_scan_that_ends_before_its_analyzers_says_so(tmp_path, monkeypatch):
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    package = tmp_path / "not-a-package.zip"
    package.write_bytes(b"this is not an archive")

    with outside_network_refused() as attempts:
        final = build_graph().invoke(eb.initial_state("broken", str(package), "upload"))

    assert attempts == []
    assert final["status"] == "failed" and not final.get("analysis_results")
    assert _ids(final["analyzer_runs"]) == IDS
    assert {
        (run["outcome"], run["reason"], run["duration_ms"]) for run in final["analyzer_runs"]
    } == {("not_attempted", "scan_ended_first", None)}


def test_cleanup_keeps_the_records_the_analyzers_wrote(unpacked):
    runs = nodes.extension_analyzer_node({**STATE, "extension_dir": unpacked}).update[
        "analyzer_runs"
    ]

    ended = nodes.cleanup_node({"analyzer_runs": runs}, coordinator="langgraph")
    assert ended.update["analyzer_runs"] == runs


# --- nothing that decides reads the records ----------------------------------------


def _decided(state):
    """What the governance step stores for a scan, without its clock readings."""

    def without_clock(value):
        if isinstance(value, dict):
            return {key: without_clock(child) for key, child in value.items() if key not in CLOCK}
        if isinstance(value, list):
            return [without_clock(child) for child in value]
        return value

    update = governance_node(copy.deepcopy(state)).update
    assert update["governance_verdict"] in ("ALLOW", "NEEDS_REVIEW", "BLOCK")
    return without_clock(json.loads(json.dumps(update, default=str)))


FAILED_RUNS = analyzer_runs.one_per_analyzer(None, step_error="crash")
CLEAN_RUNS = [
    analyzer_runs.record(
        analyzer, "verified_negative", scope=analyzer_runs._whole(analyzer.unit, True), seconds=0.1
    )
    for analyzer in analyzer_runs.ANALYZERS
]
LATE_RUNS = [
    analyzer_runs.record(analyzer, "no_match", seconds=10 * analyzer_runs.SOFT_DEADLINE_SECONDS)
    for analyzer in analyzer_runs.ANALYZERS
]


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
@pytest.mark.parametrize(
    "runs", [FAILED_RUNS, CLEAN_RUNS, LATE_RUNS], ids=["all failed", "all clean", "all late"]
)
def test_the_records_change_nothing_the_governance_step_stores(state, runs):
    """Signal pack, facts, evidence, signals, gates, rules, coverage and decision."""
    assert "analyzer_runs" not in state

    assert _decided({**state, "analyzer_runs": runs}) == _decided(state)


# Where the records are made, carried and stored, and where they are left out
# of a served report. The two analyzers only say, in a comment, where their
# failure messages are classed. The evidence record shows the records of a scan
# stored before it existed; a new scan's records are handed to it after the
# decision, and tests/scoring/test_evidence_record.py shows nothing that decides
# reads it. Nothing else names them.
HANDLES_THE_RECORDS = {
    "api/main.py",
    "api/retired_score_fields.py",
    "core/analyzer_runs.py",
    "core/analyzers/chromestats.py",
    "core/analyzers/sast.py",
    "core/extension_analyzer.py",
    "governance/evidence_record.py",
    # Compare mode leaves the records' durations out when it compares two scans.
    "pipeline/compare.py",
    # Says, in a comment, that it classes a worker's end in the records' words; reads no record.
    "worker/launcher.py",
    # Checks a worker's run record against the records' words; it decides nothing.
    "worker/record.py",
    "workflow/nodes.py",
    "workflow/state.py",
}


def test_only_the_code_that_carries_the_records_names_them():
    """No module that decides, and no report builder, reads a record."""
    package = Path(extension_shield.__file__).parent
    names_them = {
        path.relative_to(package).as_posix()
        for path in package.rglob("*.py")
        if "analyzer_runs" in path.read_text(encoding="utf-8")
    }

    assert names_them == HANDLES_THE_RECORDS
