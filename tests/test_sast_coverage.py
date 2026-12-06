"""Code coverage recorded by the SAST analyzer and carried into the signal pack."""

import pytest

from extension_shield.core.analyzers.sast import JavaScriptAnalyzer
from extension_shield.governance.signal_pack import SignalPack
from extension_shield.governance.tool_adapters import SastAdapter


def _package(tmp_path, files):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return str(tmp_path)


def _analyze(monkeypatch, root, manifest, *, fail=False):
    analyzer = JavaScriptAnalyzer()
    monkeypatch.setattr(analyzer, "_is_semgrep_installed", lambda: True)
    monkeypatch.setattr(analyzer, "_summarize_sast_findings", lambda **kwargs: None)
    monkeypatch.setattr(analyzer, "_scan_file_for_third_party_api", lambda *a, **k: None)

    def scan(file_paths, extension_dir, **kwargs):
        found = {JavaScriptAnalyzer._get_relative_path(p, extension_dir): [] for p in file_paths}
        if fail:
            found["__sast_error__"] = [{"detail": "Semgrep reported scan errors"}]
        return found

    monkeypatch.setattr(analyzer, "_run_semgrep_batch_scan", scan)
    monkeypatch.setattr(analyzer, "_run_parallel_batch_scans", scan)
    return analyzer.analyze(root, manifest=manifest)


WORKER = {"manifest_version": 3, "background": {"service_worker": "worker.js"}}


def test_every_code_file_scanned_is_complete(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1", "content/a.js": "2"})
    manifest = {**WORKER, "content_scripts": [{"js": ["content/a.js"]}]}
    coverage = _analyze(monkeypatch, root, manifest)["coverage"]
    assert coverage["state"] == "complete"
    assert (coverage["code_files"], coverage["analyzed_files"], coverage["unanalyzed_files"]) == (2, 2, 0)


def test_unreferenced_popup_script_makes_coverage_partial(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1", "popup/popup.js": "2"})
    coverage = _analyze(monkeypatch, root, WORKER)["coverage"]
    assert coverage["state"] == "partial"
    assert coverage["unanalyzed_examples"] == ["popup/popup.js"]


@pytest.mark.parametrize("name", ["dist/content.js", "vendor.min.js"])
def test_excluded_declared_script_makes_coverage_partial(monkeypatch, tmp_path, name):
    root = _package(tmp_path, {"worker.js": "1", name: "2"})
    manifest = {**WORKER, "content_scripts": [{"js": [name]}]}
    coverage = _analyze(monkeypatch, root, manifest)["coverage"]
    assert coverage["state"] == "partial"
    assert coverage["unanalyzed_examples"] == [name]
    assert coverage["skipped_files"][0]["file"] == name


def test_webassembly_makes_coverage_partial(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1", "engine.wasm": "\0asm"})
    assert _analyze(monkeypatch, root, WORKER)["coverage"]["state"] == "partial"


def test_scan_error_is_failed_coverage(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1"})
    result = _analyze(monkeypatch, root, WORKER, fail=True)
    assert result["scan_error"] is True
    assert result["coverage"]["state"] == "failed"


def test_package_without_code_is_no_code(monkeypatch, tmp_path):
    root = _package(tmp_path, {"index.html": "<p>theme</p>"})
    result = _analyze(monkeypatch, root, {"manifest_version": 3})
    assert result["sast_findings"] == {}
    assert result["coverage"]["state"] == "no_code"


def test_all_declared_scripts_excluded_is_not_analyzed(monkeypatch, tmp_path):
    root = _package(tmp_path, {"dist/worker.js": "1"})
    manifest = {"background": {"service_worker": "dist/worker.js"}}
    assert _analyze(monkeypatch, root, manifest)["coverage"]["state"] == "not_analyzed"


def test_missing_semgrep_is_failed_coverage(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1"})
    analyzer = JavaScriptAnalyzer()
    monkeypatch.setattr(analyzer, "_is_semgrep_installed", lambda: False)
    assert analyzer.analyze(root, manifest=WORKER)["coverage"]["state"] == "failed"


def _adapt(js_analysis):
    pack = SignalPack(scan_id="coverage")
    SastAdapter().adapt({"javascript_analysis": js_analysis}, pack)
    return pack.sast


def test_adapter_carries_complete_coverage():
    sast = _adapt({
        "sast_findings": {"worker.js": []},
        "coverage": {"state": "complete", "code_files": 1, "unanalyzed_files": 0},
    })
    assert sast.coverage_state == "complete"
    assert sast.coverage_complete is True


def test_adapter_records_coverage_without_findings():
    sast = _adapt({
        "sast_findings": {},
        "coverage": {"state": "no_code", "code_files": 0, "unanalyzed_files": 0},
    })
    assert sast.coverage_state == "no_code"
    assert sast.coverage_complete is False


@pytest.mark.parametrize("coverage", [None, {"state": "complete"}, {"state": "bogus", "code_files": 1, "unanalyzed_files": 0}])
def test_adapter_treats_missing_or_malformed_coverage_as_unrecorded(coverage):
    sast = _adapt({"sast_findings": {"worker.js": []}, "coverage": coverage})
    assert sast.coverage_state is None
    assert sast.coverage_complete is False


def test_adapter_scan_error_overrides_a_complete_record():
    sast = _adapt({
        "sast_findings": {"worker.js": []},
        "scan_error": True,
        "coverage": {"state": "complete", "code_files": 1, "unanalyzed_files": 0},
    })
    assert sast.coverage_state == "failed"
    assert sast.coverage_complete is False


@pytest.mark.parametrize("manifest", [
    {"manifest_version": 3, "background": None, "content_scripts": []},
    {"manifest_version": 3, "background": {"type": "service_worker", "service_worker": None}},
    {"manifest_version": 3, "content_scripts": None},
])
def test_parsed_manifest_without_scripts_is_not_a_scan_error(monkeypatch, tmp_path, manifest):
    """The manifest parser writes absent background entries as None."""
    root = _package(tmp_path, {"popup.js": "1"})
    result = _analyze(monkeypatch, root, manifest)
    assert not result.get("scan_error")
    assert result["coverage"]["state"] == "not_analyzed"
