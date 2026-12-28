"""Code coverage recorded by the SAST analyzer and carried into the signal pack."""

import os

import pytest

from extension_shield.core.analyzers.sast import (
    ERROR_KEY,
    FLOW_RULES_PATH,
    INCOMPLETE_KEY,
    JavaScriptAnalyzer,
)
from extension_shield.core.analyzers.code_inventory import INVENTORY_VERSION
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION, SignalPack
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
            found[ERROR_KEY] = [{"detail": "Semgrep reported scan errors"}]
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


def test_script_the_manifest_does_not_name_is_scanned(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1", "popup/popup.js": "2", "lib/util.mjs": "3"})
    coverage = _analyze(monkeypatch, root, WORKER)["coverage"]
    assert coverage["state"] == "complete"
    assert (coverage["analyzed_files"], coverage["unanalyzed_files"]) == (3, 0)


@pytest.mark.parametrize(
    "name", ["dist/content.js", "vendor.min.js", "lib/jquery.js", "assets/chunk-1.js"]
)
def test_script_is_not_skipped_for_its_name_or_folder(monkeypatch, tmp_path, name):
    root = _package(tmp_path, {"worker.js": "1", name: "2"})
    coverage = _analyze(monkeypatch, root, WORKER)["coverage"]
    assert coverage["state"] == "complete"
    assert coverage["skipped_files"] == []


def test_script_over_the_size_limit_makes_coverage_partial(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1", "big.js": "x" * 4096})
    analyzer_config = JavaScriptAnalyzer._load_sast_config()
    monkeypatch.setattr(
        JavaScriptAnalyzer, "_load_sast_config",
        staticmethod(lambda: {**analyzer_config, "sast_max_file_size_kb": 1}),
    )
    coverage = _analyze(monkeypatch, root, WORKER)["coverage"]
    assert coverage["state"] == "partial"
    assert coverage["unanalyzed_examples"] == ["big.js"]
    assert coverage["skipped_files"][0]["file"] == "big.js"


def test_semgrep_is_told_to_read_large_targets():
    from extension_shield.core.analyzers.sast import SEMGREP_TARGET_ARGS

    assert SEMGREP_TARGET_ARGS[:2] == ("--max-target-bytes", "0")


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


def test_only_webassembly_is_not_analyzed(monkeypatch, tmp_path):
    root = _package(tmp_path, {"engine.wasm": "1"})
    assert _analyze(monkeypatch, root, {"manifest_version": 3})["coverage"]["state"] == "not_analyzed"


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
        "coverage": {"inventory_version": CODE_INVENTORY_VERSION, "state": "complete", "code_files": 1, "unanalyzed_files": 0},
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
        "coverage": {"inventory_version": CODE_INVENTORY_VERSION, "state": "complete", "code_files": 1, "unanalyzed_files": 0},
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
    assert result["coverage"]["state"] == "complete"


def test_coverage_record_carries_the_inventory_version(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1"})
    coverage = _analyze(monkeypatch, root, WORKER)["coverage"]
    assert coverage["inventory_version"] == INVENTORY_VERSION
    assert coverage["state"] == "complete"


@pytest.mark.parametrize(
    "files",
    [
        {"worker.js": "1", "sandbox.html": "<script>eval(location.hash.slice(1))</script>"},
        {"worker.js": "1", "popup.html": '<button onclick="go()">x</button>'},
        {"worker.js": "importScripts('lib.dat');", "lib.dat": "eval(1)"},
        {"worker.js": "importScripts(base + 'x.js');"},
        {"worker.js": "1", "popup.html": '<script src="https://cdn.example.test/x.js"></script>'},
    ],
)
def test_code_the_scan_cannot_cover_makes_coverage_partial(monkeypatch, tmp_path, files):
    coverage = _analyze(monkeypatch, _package(tmp_path, files), WORKER)["coverage"]
    assert coverage["state"] == "partial"
    assert coverage["unanalyzed_files"] >= 1


def test_adapter_without_inventory_version_is_not_complete():
    sast = _adapt({
        "sast_findings": {"worker.js": []},
        "coverage": {"state": "complete", "code_files": 1, "unanalyzed_files": 0},
    })
    assert sast.coverage_state == "complete"
    assert sast.coverage_version is None
    assert sast.coverage_complete is False


# Bundled rules -------------------------------------------------------------------


def _analyzer_with_rules(monkeypatch, tmp_path, text):
    from extension_shield.core.analyzers import sast as sast_module

    rules = tmp_path / "rules.yaml"
    if text is not None:
        rules.write_text(text)
    monkeypatch.setattr(sast_module, "BUNDLED_RULES_PATH", rules)
    return JavaScriptAnalyzer()


def test_bundled_rules_are_the_only_config():
    analyzer = JavaScriptAnalyzer()
    assert analyzer.semgrep_config.endswith("custom_semgrep_rules.yaml")
    # A registry ruleset ("p/...") is a bare name, never a file path.
    assert not analyzer.semgrep_config.startswith("p/")
    assert "," not in analyzer.semgrep_config


@pytest.mark.parametrize(
    "helper, files",
    [
        ("_run_semgrep_scan", ("worker.js",)),
        ("_run_semgrep_batch_scan", (["worker.js"], "package")),
        ("_run_parallel_batch_scans", (["worker.js"], "package")),
    ],
)
def test_a_semgrep_helper_needs_a_rule_file(monkeypatch, helper, files):
    """A call that names no rule file is an error, and starts nothing."""
    monkeypatch.setattr(
        JavaScriptAnalyzer, "_invoke_semgrep", lambda *a, **k: pytest.fail("Semgrep was started")
    )
    with pytest.raises(TypeError, match="config"):
        getattr(JavaScriptAnalyzer(), helper)(*files)


@pytest.mark.parametrize(
    "text, detail",
    [
        (None, "Bundled Semgrep rules are missing"),
        ("rules: [", "Bundled Semgrep rules could not be read"),
        ("rules: []", "Bundled Semgrep rules are invalid"),
        ("rules:\n  - message: no id\n", "Bundled Semgrep rules are invalid"),
        ("just text", "Bundled Semgrep rules are invalid"),
    ],
)
def test_missing_or_invalid_rules_fail_the_scan(monkeypatch, tmp_path, text, detail):
    analyzer = _analyzer_with_rules(monkeypatch, tmp_path, text)
    assert analyzer.semgrep_config is None
    monkeypatch.setattr(analyzer, "_is_semgrep_installed", lambda: True)

    def no_scan(*args, **kwargs):
        raise AssertionError("Semgrep must not run without the bundled rules")

    monkeypatch.setattr(analyzer, "_run_semgrep_batch_scan", no_scan)
    monkeypatch.setattr(analyzer, "_run_parallel_batch_scans", no_scan)
    monkeypatch.setattr(analyzer, "_run_semgrep_scan", no_scan)
    pkg = tmp_path / "pkg"
    root = _package(pkg, {"worker.js": "1"})
    result = analyzer.analyze(root, manifest=WORKER)
    assert result["scan_error"] is True
    assert result["scan_error_detail"] == detail
    assert result["coverage"]["state"] == "failed"


def test_file_semgrep_did_not_finish_is_not_analyzed(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1", "content/a.js": "2"})
    manifest = {**WORKER, "content_scripts": [{"js": ["content/a.js"]}]}
    analyzer = JavaScriptAnalyzer()
    monkeypatch.setattr(analyzer, "_is_semgrep_installed", lambda: True)
    monkeypatch.setattr(analyzer, "_summarize_sast_findings", lambda **kwargs: None)
    monkeypatch.setattr(analyzer, "_scan_file_for_third_party_api", lambda *a, **k: None)
    finding = {"check_id": "rule", "path": "content/a.js"}

    def scan(file_paths, extension_dir, **kwargs):
        return {
            "worker.js": [],
            "content/a.js": [finding],
            INCOMPLETE_KEY: [{"file": "content/a.js", "reason": "Semgrep did not finish this file (Timeout)"}],
        }

    monkeypatch.setattr(analyzer, "_run_semgrep_batch_scan", scan)
    result = analyzer.analyze(root, manifest=manifest)

    assert not result["scan_error"]
    assert result["sast_findings"] == {"worker.js": [], "content/a.js": [finding]}
    coverage = result["coverage"]
    assert coverage["state"] == "partial"
    assert (coverage["analyzed_files"], coverage["unanalyzed_files"]) == (1, 1)
    assert coverage["unanalyzed_examples"] == ["content/a.js"]
    assert coverage["skipped_files"] == [
        {"file": "content/a.js", "reason": "Semgrep did not finish this file (Timeout)"}
    ]


def test_adapter_keeps_the_position_of_every_match_on_a_line():
    def hit(start, end):
        return {
            "check_id": "x.y.keylogger", "start": {"line": 1, "offset": start},
            "end": {"line": 1, "offset": end}, "extra": {"severity": "WARNING", "message": "m"},
        }

    sast = _adapt({
        "sast_findings": {"bundle.js": [hit(10, 40), hit(9000, 9050), {"check_id": "x.y.other", "start": {"line": 1}, "extra": {}}]},
        "coverage": {"state": "complete", "code_files": 1, "unanalyzed_files": 0},
    })
    by_rule = {f.check_id: f for f in sast.deduped_findings}
    assert by_rule["x.y.keylogger"].spans == [[10, 40], [9000, 9050]]
    assert by_rule["x.y.other"].spans is None


def test_min_js_targets_are_passed_under_a_neutral_name(tmp_path):
    """Semgrep leaves out any target named *.min.js without saying so."""
    real = tmp_path / "pkg" / "background.min.js"
    real.parent.mkdir()
    real.write_text("1")
    plain = tmp_path / "pkg" / "content.js"
    plain.write_text("2")
    alias_dir = tmp_path / "aliases"
    alias_dir.mkdir()

    targets, aliases = JavaScriptAnalyzer._alias_targets([str(real), str(plain)], str(alias_dir))

    assert targets[1] == str(plain)
    assert ".min." not in targets[0].rsplit("/", 1)[-1]
    assert targets[0].endswith(".js")
    assert open(targets[0]).read() == "1"
    assert list(aliases.values()) == [str(real)]


def test_alias_paths_are_reported_as_the_real_file(tmp_path):
    import json
    import subprocess

    real = str(tmp_path / "pkg" / "a.min.js")
    alias = str(tmp_path / "aliases" / "m0.js")
    payload = {
        "results": [{"check_id": "r.x", "path": alias, "extra": {}}],
        "errors": [],
        "paths": {"scanned": [alias]},
    }
    result = subprocess.CompletedProcess([], 1, stdout=json.dumps(payload), stderr="")

    evidence = JavaScriptAnalyzer._decode_semgrep_result(result, [real], {alias: real})

    assert evidence["scan_error"] is None
    assert [f["path"] for f in evidence["results"]] == [real]


def test_a_min_js_file_is_read_by_semgrep(tmp_path):
    if not JavaScriptAnalyzer._resolve_semgrep_executable():
        pytest.skip("semgrep not installed")
    root = _package(tmp_path, {"background.min.js": 'const pw = document.querySelector(\'input[type="password"]\').value;\n'})
    from extension_shield.core.analyzers.sast import BUNDLED_RULES_PATH

    found = JavaScriptAnalyzer._run_semgrep_batch_scan(
        [str(tmp_path / "background.min.js")], root, config=str(BUNDLED_RULES_PATH)
    )

    assert ERROR_KEY not in found
    assert any("password_extraction" in f["check_id"] for f in found["background.min.js"])


def test_a_script_declared_with_a_dot_prefix_is_scanned_once(monkeypatch, tmp_path):
    root = _package(tmp_path, {"js/worker.js": "1"})
    seen = []
    analyzer = JavaScriptAnalyzer()
    monkeypatch.setattr(analyzer, "_is_semgrep_installed", lambda: True)
    monkeypatch.setattr(analyzer, "_summarize_sast_findings", lambda **kwargs: None)

    def scan(file_paths, extension_dir, **kwargs):
        # The data-flow rules run over the same files in a second run.
        if kwargs.get("config") != str(FLOW_RULES_PATH):
            seen.extend(file_paths)
        return {JavaScriptAnalyzer._get_relative_path(p, extension_dir): [] for p in file_paths}

    monkeypatch.setattr(analyzer, "_run_semgrep_batch_scan", scan)
    monkeypatch.setattr(analyzer, "_run_parallel_batch_scans", scan)
    result = analyzer.analyze(
        root, manifest={"manifest_version": 3, "background": {"service_worker": "./js/worker.js"}}
    )

    assert len(seen) == 1
    assert result["coverage"]["state"] == "complete"


def test_a_reference_to_a_file_that_is_not_packaged_keeps_coverage_complete(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "importScripts('left-over.js');"})
    coverage = _analyze(monkeypatch, root, WORKER)["coverage"]
    assert coverage["state"] == "complete"
    assert coverage["absent_references"] == 1
    assert coverage["unresolved_references"] == 0


# -- inventory v6: a chrome.scripting path with an unknown part ----------------

LANGUAGE_LOADER = "chrome.scripting.executeScript({target, files: ['lang/' + code + '.js']})"


def test_a_computed_name_is_covered_when_every_script_it_can_name_was_analyzed(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": LANGUAGE_LOADER, "lang/en.js": "1", "lang/fr.js": "2"})
    coverage = _analyze(monkeypatch, root, WORKER)["coverage"]
    assert coverage["state"] == "complete"
    assert (coverage["pattern_references"], coverage["unresolved_references"]) == (1, 0)
    assert (coverage["code_files"], coverage["analyzed_files"]) == (3, 3)


def test_one_unanalyzed_script_in_the_folder_keeps_coverage_partial(monkeypatch, tmp_path):
    root = _package(
        tmp_path, {"worker.js": LANGUAGE_LOADER, "lang/en.js": "1", "lang/big.js": "x" * 4096}
    )
    analyzer_config = JavaScriptAnalyzer._load_sast_config()
    monkeypatch.setattr(
        JavaScriptAnalyzer, "_load_sast_config",
        staticmethod(lambda: {**analyzer_config, "sast_max_file_size_kb": 1}),
    )
    coverage = _analyze(monkeypatch, root, WORKER)["coverage"]
    assert coverage["state"] == "partial"
    assert coverage["unanalyzed_examples"] == ["lang/big.js"]
    assert coverage["pattern_references"] == 1


def test_code_found_by_its_text_is_scanned_as_a_script(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "1", "a/b.txt": "run()"})
    coverage = _analyze(monkeypatch, root, WORKER)["coverage"]
    assert coverage["state"] == "complete"
    assert (coverage["code_files"], coverage["analyzed_files"]) == (2, 2)


THEME = {"manifest_version": 3, "name": "t", "version": "1", "theme": {"colors": {"frame": [1, 2, 3]}}}


def test_code_found_only_by_its_text_does_not_make_coverage_complete(monkeypatch, tmp_path):
    root = _package(tmp_path, {"README.md": "Source:\nhttps://example.test/theme\nload()\n"})
    coverage = _analyze(monkeypatch, root, THEME)["coverage"]
    assert coverage["state"] == "no_code"
    assert (coverage["code_files"], coverage["analyzed_files"]) == (1, 1)


def test_a_named_file_with_another_extension_is_not_renamed_for_semgrep(monkeypatch, tmp_path):
    root = _package(tmp_path, {"worker.js": "importScripts('lib.dat');", "lib.dat": "eval(1)", "a/b.txt": "run()"})
    seen = {}

    def scan(file_paths, extension_dir, **kwargs):
        seen["as_script"] = kwargs.get("as_script")
        return {JavaScriptAnalyzer._get_relative_path(p, extension_dir): [] for p in file_paths}

    analyzer = JavaScriptAnalyzer()
    monkeypatch.setattr(analyzer, "_is_semgrep_installed", lambda: True)
    monkeypatch.setattr(analyzer, "_summarize_sast_findings", lambda **kwargs: None)
    monkeypatch.setattr(analyzer, "_scan_file_for_third_party_api", lambda *a, **k: None)
    monkeypatch.setattr(analyzer, "_run_semgrep_batch_scan", scan)
    monkeypatch.setattr(analyzer, "_run_parallel_batch_scans", scan)
    analyzer.analyze(root, manifest=WORKER)
    assert seen["as_script"] == {os.path.normpath(os.path.join(root, "a/b.txt"))}


def test_a_file_with_another_extension_is_passed_under_a_script_name(tmp_path):
    real = tmp_path / "pkg" / "lib.dat"
    real.parent.mkdir()
    real.write_text("1")
    alias_dir = tmp_path / "aliases"
    alias_dir.mkdir()

    targets, aliases = JavaScriptAnalyzer._alias_targets([str(real)], str(alias_dir), {str(real)})

    assert targets[0].endswith(".js")
    assert open(targets[0]).read() == "1"
    assert aliases == {targets[0]: str(real)}


def test_a_file_with_another_extension_keeps_its_name_unless_found_by_its_text(tmp_path):
    real = tmp_path / "pkg" / "lib.dat"
    real.parent.mkdir()
    real.write_text("1")
    targets, aliases = JavaScriptAnalyzer._alias_targets([str(real)], str(tmp_path))
    assert (targets, aliases) == ([str(real)], {})


def test_a_file_with_another_extension_is_read_by_semgrep(tmp_path):
    if not JavaScriptAnalyzer._resolve_semgrep_executable():
        pytest.skip("semgrep not installed")
    root = _package(tmp_path, {"lib/helper.txt": 'const pw = document.querySelector(\'input[type="password"]\').value;\n'})
    from extension_shield.core.analyzers.sast import BUNDLED_RULES_PATH

    helper = str(tmp_path / "lib/helper.txt")
    found = JavaScriptAnalyzer._run_semgrep_batch_scan(
        [helper], root, config=str(BUNDLED_RULES_PATH), as_script={helper}
    )

    assert ERROR_KEY not in found
    assert any("password_extraction" in f["check_id"] for f in found["lib/helper.txt"])
