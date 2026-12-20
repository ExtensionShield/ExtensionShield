"""Both coordinators scan the sample package the same way, by every route.

The sample package is scanned by the LangGraph graph and by the typed
coordinator: as an upload, as a store listing, and down the routes that end a
scan early or with gaps. The two final states are compared field by field.
Only the fields in ``compare.VOLATILE`` (clock readings and what is worked out
from them) and the unpacked folder's random name may differ. The outside
network is refused, and no scan may try to reach it.
"""

import subprocess
from unittest.mock import MagicMock

import pytest

from extension_shield.core import store_download
from extension_shield.core.analyzers.entropy import EntropyAnalyzer
from extension_shield.core.analyzers.sast import JavaScriptAnalyzer
from extension_shield.pipeline.compare import differences
from extension_shield.pipeline.coordinator import TypedPipeline
from extension_shield.workflow import nodes
from extension_shield.workflow.graph import build_graph
from tests.pipeline.helpers import as_text, initial_state, scanning

FAILED, COMPLETED = "failed", "completed"


def _raising_runner(message):
    runner = MagicMock()
    runner.analyze.side_effect = RuntimeError(message)
    runner.runs = []
    return MagicMock(return_value=runner)


def _semgrep_times_out(*args, **kwargs):
    raise subprocess.TimeoutExpired("semgrep", 1)


def _entropy_fails(self, *args, **kwargs):
    raise RuntimeError("entropy failed")


def _download_fails(store_url):
    raise RuntimeError("download failed")


# Route → (how the scan is asked for, what is changed for it, how it ends)
CASES = {
    "upload": ("upload", {}, COMPLETED),
    "store listing": ("store", {}, COMPLETED),
    "not a package": ("nonsense", {}, FAILED),
    "too many files": ("upload", {"env": {"ZIP_EXTRACT_MAX_FILES": "2"}}, FAILED),
    "download fails": (
        "store",
        {"attr": (store_download, "download_from_store", _download_fails)},
        FAILED,
    ),
    "one analyzer fails": (
        "upload",
        {"attr": (EntropyAnalyzer, "analyze", _entropy_fails)},
        COMPLETED,
    ),
    "semgrep times out": (
        "upload",
        {"attr": (JavaScriptAnalyzer, "_invoke_semgrep", staticmethod(_semgrep_times_out))},
        COMPLETED,
    ),
    "rate limited": (
        "upload",
        {"attr": (nodes, "ExtensionAnalyzer", _raising_runner("429 rate limit exceeded"))},
        COMPLETED,
    ),
    "analysis step fails": (
        "upload",
        {"attr": (nodes, "ExtensionAnalyzer", _raising_runner("analysis exploded"))},
        FAILED,
    ),
}


def _scan(make, work, route, change, data):
    """One scan of the package ``data`` down ``route`` by the coordinator ``make`` builds."""
    initial = initial_state(work, route, data)
    with scanning(work, change) as attempts:
        state = make().invoke(initial)
    return state, attempts


@pytest.mark.parametrize("case", list(CASES))
def test_both_coordinators_give_the_same_scan(case, tmp_path, package_bytes):
    route, change, status = CASES[case]
    old, old_attempts = _scan(build_graph, tmp_path / "old", route, change, package_bytes)
    new, new_attempts = _scan(TypedPipeline, tmp_path / "new", route, change, package_bytes)

    assert old["status"] == status, old.get("error")
    assert differences(as_text(old, tmp_path / "old"), as_text(new, tmp_path / "new")) == []
    assert old_attempts == new_attempts == []


def test_an_upload_and_a_store_scan_reach_a_decision_and_a_record(tmp_path, package_bytes):
    """The cases above compare whole scans; this one checks they are real scans."""
    for route in ("upload", "store"):
        state, _ = _scan(TypedPipeline, tmp_path / route, route, {}, package_bytes)
        assert state["governance_verdict"] in {"ALLOW", "NEEDS_REVIEW", "BLOCK"}
        assert state["evidence_record"]["record_kind"] == "extensionshield.evidence_record"
        # Semgrep ran and matched: the comparison above is of a real static analysis.
        assert state["analyzer_runs"][1]["outcome"] == "match"
        assert [run["analyzer_id"] for run in state["analyzer_runs"]] == [
            "manifest.permissions",
            "semgrep.bundled",
            "entropy",
            "chrome_stats",
        ]
