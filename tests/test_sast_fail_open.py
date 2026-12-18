"""
Regression tests for D2: the SAST analyzer failed open on Semgrep execution
failure (timeout/crash/empty output), silently returning empty findings that
the scoring engine treated as a clean SAST layer.

A failed scan is MISSING coverage, not a clean result. The analyzer now emits an
explicit error sentinel, the adapter records ``scan_error`` on the signal pack,
and the engine forces NEEDS_REVIEW so a failed malware scan can never clear an
extension as safe — even when VirusTotal coverage is clean.
"""

import json
import subprocess

import pytest

from extension_shield.core.analyzers.sast import FLOW_RULES_PATH, JavaScriptAnalyzer
from extension_shield.governance.tool_adapters import SignalPackBuilder
from tests.scoring.decide_pack import decide_pack
from extension_shield.scoring.models import Decision
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION

NETWORK_RESULT = {"enabled": True, "confidence": 0.7}

MANIFEST = {"manifest_version": 3, "name": "t", "version": "1.0"}


def _score(analysis_results):
    sp = SignalPackBuilder().build(
        scan_id="t", analysis_results=analysis_results, manifest=MANIFEST, metadata={}
    )
    res = decide_pack(sp, manifest=MANIFEST)
    return sp, res


# --- runner emits the sentinel on a genuine failure -------------------------


def test_batch_runner_emits_error_sentinel_on_timeout(monkeypatch):
    import extension_shield.core.analyzers.sast as sast_mod

    def boom(*a, **k):
        raise subprocess.TimeoutExpired(cmd="semgrep", timeout=1)

    monkeypatch.setattr(sast_mod.subprocess, "run", boom)
    result = JavaScriptAnalyzer._run_semgrep_batch_scan(["/tmp/x.js"], "/tmp", "config.yaml", 1)
    assert "__sast_error__" in result


def test_batch_runner_emits_error_sentinel_on_empty_output(monkeypatch):
    import extension_shield.core.analyzers.sast as sast_mod

    class _R:
        stdout = ""  # semgrep --json always emits JSON; empty == failure
        returncode = 2

    monkeypatch.setattr(sast_mod.subprocess, "run", lambda *a, **k: _R())
    result = JavaScriptAnalyzer._run_semgrep_batch_scan(["/tmp/x.js"], "/tmp", "config.yaml", 30)
    assert "__sast_error__" in result


def test_resolve_semgrep_from_active_python_venv(monkeypatch, tmp_path):
    import extension_shield.core.analyzers.sast as sast_mod

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    semgrep_bin = bin_dir / "semgrep"
    semgrep_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    semgrep_bin.chmod(0o755)

    monkeypatch.delenv("SEMGREP_BIN", raising=False)
    monkeypatch.setattr(sast_mod.shutil, "which", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(sast_mod.sys, "executable", str(bin_dir / "python3"))

    assert JavaScriptAnalyzer._resolve_semgrep_executable() == str(semgrep_bin)


def test_batch_runner_uses_resolved_semgrep_executable(monkeypatch, tmp_path):
    import extension_shield.core.analyzers.sast as sast_mod

    semgrep_bin = tmp_path / "semgrep"
    semgrep_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    semgrep_bin.chmod(0o755)

    class _R:
        stdout = json.dumps(
            {"results": [], "errors": [], "paths": {"scanned": [str(tmp_path / "x.js")]}}
        )
        returncode = 0

    calls = {}

    def fake_run(cmd, **_kwargs):
        calls["cmd"] = cmd
        return _R()

    monkeypatch.setattr(
        JavaScriptAnalyzer,
        "_resolve_semgrep_executable",
        staticmethod(lambda: str(semgrep_bin)),
    )
    monkeypatch.setattr(sast_mod.subprocess, "run", fake_run)

    result = JavaScriptAnalyzer._run_semgrep_batch_scan(
        [str(tmp_path / "x.js")], str(tmp_path), "config.yaml", 30
    )

    assert calls["cmd"][0] == str(semgrep_bin)
    assert result == {"x.js": []}


@pytest.mark.parametrize(
    ("errors", "complete", "returncode", "expected"),
    [
        ([{"type": "PartialParsing"}], True, 0, "Semgrep reported scan errors"),
        ([], False, 0, "Semgrep did not analyze every requested file"),
        ([], True, 2, "Semgrep exited with status 2"),
    ],
)
def test_batch_retains_findings_when_coverage_is_incomplete(
    errors, complete, returncode, expected, monkeypatch, tmp_path
):
    source = str(tmp_path / "app.js")
    finding = {"path": source, "check_id": "local-synthetic-rule"}
    response = subprocess.CompletedProcess(
        args=[],
        returncode=returncode,
        stdout=json.dumps(
            {
                "results": [finding],
                "errors": errors,
                "paths": {"scanned": [source] if complete else []},
            }
        ),
    )
    monkeypatch.setattr(JavaScriptAnalyzer, "_resolve_semgrep_executable", lambda: "semgrep")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: response)

    result = JavaScriptAnalyzer._run_semgrep_batch_scan([source], str(tmp_path), "config.yaml")

    assert result["app.js"] == [finding]
    assert result["__sast_error__"] == [{"detail": expected}]


def test_manifest_script_selection_is_confined_to_extension_root(monkeypatch, tmp_path):
    extension = tmp_path / "extension"
    extension.mkdir()
    (extension / "app.js").write_text("const fixture = true;")
    outside = tmp_path / "sample.js"
    outside.write_text("const fixture = false;")
    (extension / "linked.js").symlink_to(outside)
    seen = []

    def scan(file_paths, **kwargs):
        # The data-flow rules run over the same files in a second run.
        if kwargs.get("config") != str(FLOW_RULES_PATH):
            seen.extend(file_paths)
        return {"app.js": []}

    monkeypatch.setattr(JavaScriptAnalyzer, "_is_semgrep_installed", staticmethod(lambda: True))
    monkeypatch.setattr(JavaScriptAnalyzer, "_run_semgrep_batch_scan", staticmethod(scan))
    monkeypatch.setattr(
        JavaScriptAnalyzer, "_summarize_sast_findings", lambda *args, **kwargs: None
    )

    result = JavaScriptAnalyzer().analyze(
        str(extension),
        manifest={"background": {"scripts": ["app.js", "linked.js"]}},
    )

    assert seen == [str(extension / "app.js")]
    assert result["scan_error"] is True
    assert result["sast_findings"] == {"app.js": []}


# --- analyze() propagates scan_error and strips the sentinel ----------------


def test_analyze_propagates_scan_error_and_strips_sentinel(tmp_path, monkeypatch):
    (tmp_path / "bg.js").write_text("console.log(1);", encoding="utf-8")
    manifest = {**MANIFEST, "background": {"service_worker": "bg.js"}}

    monkeypatch.setattr(JavaScriptAnalyzer, "_is_semgrep_installed", staticmethod(lambda: True))
    monkeypatch.setattr(
        JavaScriptAnalyzer,
        "_run_semgrep_batch_scan",
        staticmethod(lambda *a, **k: {"__sast_error__": [{"detail": "timeout"}]}),
    )

    result = JavaScriptAnalyzer().analyze(str(tmp_path), manifest=manifest)

    assert result.get("scan_error") is True
    assert result.get("scan_error_detail") == "timeout"
    # The sentinel must never leak into findings as a fake "file".
    assert "__sast_error__" not in (result.get("sast_findings") or {})


def test_analyze_reports_scan_error_when_semgrep_unavailable(tmp_path, monkeypatch):
    (tmp_path / "bg.js").write_text("console.log(1);", encoding="utf-8")
    manifest = {**MANIFEST, "background": {"service_worker": "bg.js"}}

    monkeypatch.setattr(JavaScriptAnalyzer, "_is_semgrep_installed", staticmethod(lambda: False))

    result = JavaScriptAnalyzer().analyze(str(tmp_path), manifest=manifest)

    assert result["scan_error"] is True
    assert result["scan_error_detail"] == "Semgrep executable unavailable"
    assert result["sast_findings"] == {}


# --- engine forces NEEDS_REVIEW on scan_error (the false-safe is closed) -----


def test_scan_error_forces_review_even_with_network_coverage():
    sp, res = _score(
        {
            "javascript_analysis": {
                "sast_findings": {},
                "scan_error": True,
                "scan_error_detail": "timeout",
            },
            "network_analysis": NETWORK_RESULT,
        }
    )
    assert sp.sast.scan_error is True
    assert res.decision == Decision.NEEDS_REVIEW
    assert res.decision != Decision.ALLOW


def test_clean_scan_with_network_coverage_still_allows():
    """Control: identical inputs but no scan error must still clear as ALLOW,
    proving the NEEDS_REVIEW above is caused specifically by scan_error."""
    sp, res = _score(
        {
            "javascript_analysis": {
                "sast_findings": {"app.js": []},
                "scan_error": False,
                "coverage": {"inventory_version": CODE_INVENTORY_VERSION, "state": "complete", "code_files": 1, "unanalyzed_files": 0},
            },
            "network_analysis": NETWORK_RESULT,
        }
    )
    assert sp.sast.scan_error is False
    assert res.decision == Decision.ALLOW


def test_malformed_manifest_references_preserve_valid_targets(monkeypatch, tmp_path):
    (tmp_path / "worker.js").write_text("const fixture = true;")
    analyzer = JavaScriptAnalyzer()
    monkeypatch.setattr(analyzer, "_is_semgrep_installed", lambda: True)
    monkeypatch.setattr(analyzer, "_summarize_sast_findings", lambda **kwargs: None)
    recorded = []

    def scan(file_paths, **kwargs):
        if kwargs.get("config") != str(FLOW_RULES_PATH):
            recorded.extend(file_paths)
        return {"worker.js": []}

    monkeypatch.setattr(analyzer, "_run_semgrep_batch_scan", scan)
    manifest = {
        "background": {"service_worker": "worker.js"},
        "content_scripts": [{"js": ["", {"path": "invalid"}]}, {"js": "not-a-list"}],
    }

    result = analyzer.analyze(str(tmp_path), manifest=manifest)

    assert recorded == [str(tmp_path / "worker.js")]
    assert result["scan_error"] is True
    assert result["sast_findings"] == {"worker.js": []}


def test_empty_findings_exit_one_is_incomplete(tmp_path):
    source = str(tmp_path / "app.js")
    result = subprocess.CompletedProcess(
        args=[],
        returncode=1,
        stdout=json.dumps({"results": [], "errors": [], "paths": {"scanned": [source]}}),
    )

    assert JavaScriptAnalyzer._decode_semgrep_result(result, [source])["scan_error"]


# --- a warning about one file leaves that file unread, not the scan failed ----

def _decode(tmp_path, errors, *, scanned=True):
    source = str(tmp_path / "app.js")
    other = str(tmp_path / "big.js")
    finding = {"path": other, "check_id": "local-synthetic-rule"}
    result = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout=json.dumps(
            {
                "results": [finding],
                "errors": errors,
                "paths": {"scanned": [source, other] if scanned else [source]},
            }
        ),
    )
    return JavaScriptAnalyzer._decode_semgrep_result(result, [source, other]), other, finding


@pytest.mark.parametrize(
    ("kind", "label"),
    [
        ("Timeout", "Timeout"),
        (["PartialParsing", [{"path": "big.js"}]], "PartialParsing"),
    ],
)
def test_warning_that_names_a_requested_file_marks_only_that_file(tmp_path, kind, label):
    evidence, other, finding = _decode(
        tmp_path, [{"level": "warn", "type": kind, "path": str(tmp_path / "big.js")}]
    )
    assert evidence["scan_error"] is None
    assert evidence["incomplete"] == {other: label}
    assert evidence["results"] == [finding]


@pytest.mark.parametrize(
    "error",
    [
        {"level": "warn", "type": "Timeout"},                           # names no file
        {"level": "warn", "type": "Timeout", "path": "/elsewhere/x.js"},  # not a requested file
        {"level": "error", "type": "Fatal", "path": "big.js"},          # not a warning
        "not an object",
    ],
)
def test_any_other_error_still_fails_the_scan(tmp_path, error):
    if isinstance(error, dict) and error.get("path") == "big.js":
        error = {**error, "path": str(tmp_path / "big.js")}
    evidence, _, _ = _decode(tmp_path, [error])
    assert evidence["scan_error"] == "Semgrep reported scan errors"


def test_batch_reports_the_unfinished_file(monkeypatch, tmp_path):
    source = str(tmp_path / "app.js")
    response = subprocess.CompletedProcess(
        args=[],
        returncode=0,
        stdout=json.dumps(
            {
                "results": [],
                "errors": [{"level": "warn", "type": "Timeout", "path": source}],
                "paths": {"scanned": [source]},
            }
        ),
    )
    monkeypatch.setattr(JavaScriptAnalyzer, "_resolve_semgrep_executable", lambda: "semgrep")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: response)
    monkeypatch.setattr(
        JavaScriptAnalyzer, "_scan_file_for_third_party_api", staticmethod(lambda *a, **k: None)
    )

    result = JavaScriptAnalyzer._run_semgrep_batch_scan([source], str(tmp_path), "config.yaml")

    assert "__sast_error__" not in result
    assert result["__sast_incomplete__"] == [
        {"file": "app.js", "reason": "Semgrep did not finish this file (Timeout)"}
    ]
