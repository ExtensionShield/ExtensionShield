"""The sample package, scanned from start to end by every route.

The package is scanned as an upload, as a store listing, and down the routes
that end a scan early or with gaps. Each ends as it should, and only a scan
with a verdict seals an evidence record. The name of the folder a package is
unpacked into changes nothing. The outside network is refused, and no scan may
try to reach it.
"""

import os
import subprocess
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from extension_shield.core import store_download
from extension_shield.core.analyzers.entropy import EntropyAnalyzer
from extension_shield.core.analyzers.sast import JavaScriptAnalyzer
from extension_shield.governance import evidence_record
from extension_shield.pipeline.coordinator import TypedPipeline
from extension_shield.workflow import nodes
from tests.pipeline.helpers import as_text, initial_state, scanning

# How a scan ends: its status, and whether it has a verdict and an evidence record.
FAILED = ("failed", False)
UNDECIDED = ("completed", False)
DECIDED = ("completed", True)
VERDICTS = {"ALLOW", "NEEDS_REVIEW", "BLOCK"}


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
    "upload": ("upload", {}, DECIDED),
    "store listing": ("store", {}, DECIDED),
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
        DECIDED,
    ),
    "semgrep times out": (
        "upload",
        {"attr": (JavaScriptAnalyzer, "_invoke_semgrep", staticmethod(_semgrep_times_out))},
        DECIDED,
    ),
    "rate limited": (
        "upload",
        {"attr": (nodes, "ExtensionAnalyzer", _raising_runner("429 rate limit exceeded"))},
        UNDECIDED,
    ),
    "analysis step fails": (
        "upload",
        {"attr": (nodes, "ExtensionAnalyzer", _raising_runner("analysis exploded"))},
        FAILED,
    ),
}


def _scan(work, route, change, data):
    """One scan of the package ``data`` down ``route``."""
    initial = initial_state(work, route, data)
    with scanning(work, change) as attempts:
        state = TypedPipeline().invoke(initial)
    return state, attempts


@pytest.mark.parametrize("case", list(CASES))
def test_each_route_ends_as_it_should(case, tmp_path, package_bytes):
    route, change, (status, decided) = CASES[case]
    state, attempts = _scan(tmp_path, route, change, package_bytes)

    assert state["status"] == status, state.get("error")
    assert (state.get("governance_verdict") in VERDICTS) is decided
    assert bool(state.get("evidence_record")) is decided
    assert attempts == []


def _unpacked_into(name):
    """tempfile.mkdtemp, giving each folder a package is unpacked into a fixed name ending in ``name``."""
    real = tempfile.mkdtemp

    def mkdtemp(*args, **kwargs):
        if str(kwargs.get("prefix") or "").startswith("extracted_"):
            folder = os.path.join(kwargs["dir"], kwargs["prefix"] + name)
            os.mkdir(folder, 0o700)
            return folder
        return real(*args, **kwargs)

    return mkdtemp


# What the entropy analyzer reports for the sample package, whatever its folder's
# name: both scripts read, by path inside the package; none skipped; none flagged.
ENTROPY = (["content.js", "quillmark_worker.js"], 0, 0)

# Clock readings, and what is worked out from them.
CLOCK = {
    "start_time", "end_time", "duration_ms", "late", "as_of", "created_at", "triggered_at", "timestamp", "extracted_at",
}  # fmt: skip


def _without_clock(value):
    if isinstance(value, dict):
        return {key: _without_clock(child) for key, child in value.items() if key not in CLOCK}
    if isinstance(value, list):
        return [_without_clock(child) for child in value]
    return value


def _comparable(state, work):
    """``state`` without its clock readings and the record hash, which covers the scan's time."""
    text = _without_clock(as_text(state, work))
    del text["evidence_record"]["hashes"]["record"]
    return text


def _entropy(state):
    result = state["analysis_results"]["entropy_analysis"]
    paths = sorted(item["file_path"] for item in result["file_results"])
    return paths, result["files_skipped"], result["obfuscated_files"]


@pytest.mark.parametrize("word", ["vue", "lib"])
def test_the_unpacked_folders_name_changes_nothing(word, tmp_path, package_bytes):
    """The name of the folder a package is unpacked into is not part of the package."""
    with patch.object(tempfile, "mkdtemp", _unpacked_into(f"0001{word}")):
        named, _ = _scan(tmp_path / "named", "upload", {}, package_bytes)
    with patch.object(tempfile, "mkdtemp", _unpacked_into("00000001")):
        plain, _ = _scan(tmp_path / "plain", "upload", {}, package_bytes)

    assert named["status"] == plain["status"] == "completed", named.get("error")
    assert named["extension_dir"].endswith(f"_0001{word}")
    assert plain["extension_dir"].endswith("_00000001")
    assert _entropy(named) == _entropy(plain) == ENTROPY
    assert _comparable(named, tmp_path / "named") == _comparable(plain, tmp_path / "plain")


def test_an_upload_and_a_store_scan_reach_a_decision_and_a_record(tmp_path, package_bytes):
    """The cases above check how a scan ends; this one checks they are real scans."""
    for route in ("upload", "store"):
        state, _ = _scan(tmp_path / route, route, {}, package_bytes)
        assert state["governance_verdict"] in VERDICTS
        record = state["evidence_record"]
        assert evidence_record.problems(record) == []
        assert evidence_record.coordinator_of(record) == "typed"
        # Semgrep ran and matched: the scans above hold a real static analysis.
        assert state["analyzer_runs"][1]["outcome"] == "match"
        assert [run["analyzer_id"] for run in state["analyzer_runs"]] == [
            "manifest.permissions",
            "semgrep.bundled",
            "entropy",
            "chrome_stats",
        ]
