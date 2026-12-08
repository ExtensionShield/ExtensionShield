"""Coverage floor: what a build may allow, and what the rollback build may not.

Two versions are kept apart on purpose (ADR 0005 §1.4):

- ``code_inventory.INVENTORY_VERSION``: the checks this build implements. The
  analyzer stamps it on every scan.
- ``signal_pack.CODE_INVENTORY_VERSION``: the version ALLOW requires.

On a full build they are equal. The rollback build for an inventory change is the
tree that requires the new version but implements the old one. These tests run
unchanged on both. On the rollback build they are the acceptance test: it can
neither revive a withdrawn ALLOW nor issue complete coverage at the version it
does not implement.
"""

import json

import pytest

from extension_shield.core.analyzers import code_inventory
from extension_shield.core.analyzers.sast import JavaScriptAnalyzer
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION, SignalPack
from extension_shield.governance.tool_adapters import SastAdapter
from extension_shield.scoring.engine import ScoringEngine
from tests.scoring.utils import make_min_signal_pack, make_test_manifest, set_code_coverage

IMPLEMENTED = code_inventory.INVENTORY_VERSION
REQUIRED = CODE_INVENTORY_VERSION
ROLLBACK_BUILD = IMPLEMENTED < REQUIRED
MANIFEST = {"manifest_version": 3, "name": "floor", "version": "1.0", "background": {"service_worker": "worker.js"}}


def _verdict(pack):
    return ScoringEngine().calculate_scores(pack, make_test_manifest()).decision.value


def _stored(version):
    pack = set_code_coverage(make_min_signal_pack())
    pack.sast.coverage_version = version
    return pack


def _fresh_scan(monkeypatch, tmp_path, files):
    """Run the real analyzer and adapter on a package, with the Semgrep call stubbed clean."""
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
    (tmp_path / "manifest.json").write_text(json.dumps(MANIFEST))
    analyzer = JavaScriptAnalyzer()
    monkeypatch.setattr(analyzer, "_is_semgrep_installed", lambda: True)
    monkeypatch.setattr(analyzer, "_summarize_sast_findings", lambda **kwargs: None)
    monkeypatch.setattr(analyzer, "_scan_file_for_third_party_api", lambda *a, **k: None)

    def scan(file_paths, extension_dir, **kwargs):
        return {JavaScriptAnalyzer._get_relative_path(p, extension_dir): [] for p in file_paths}

    monkeypatch.setattr(analyzer, "_run_semgrep_batch_scan", scan)
    monkeypatch.setattr(analyzer, "_run_parallel_batch_scans", scan)
    analysis = analyzer.analyze(str(tmp_path), manifest=MANIFEST)
    pack = make_min_signal_pack()
    SastAdapter().adapt({"javascript_analysis": analysis}, pack)
    return analysis, pack


def test_the_build_never_implements_more_than_scoring_requires():
    assert IMPLEMENTED <= REQUIRED


@pytest.mark.parametrize("version", [None, 1, REQUIRED - 1, REQUIRED + 1])
def test_a_claim_under_any_other_version_is_not_allowed(version):
    """A withdrawn ALLOW stays withdrawn: only the required version can clear."""
    assert _verdict(_stored(version)) == "NEEDS_REVIEW"


def test_a_claim_under_the_required_version_is_allowed():
    """Control: a claim made when the required checks ran stays valid."""
    assert _verdict(_stored(REQUIRED)) == "ALLOW"


def test_the_analyzer_stamps_only_the_version_it_implements(monkeypatch, tmp_path):
    analysis, pack = _fresh_scan(monkeypatch, tmp_path, {"worker.js": "1"})
    assert analysis["coverage"]["inventory_version"] == IMPLEMENTED
    assert pack.sast.coverage_version == IMPLEMENTED
    assert analysis["coverage"]["state"] == "complete"


def test_a_clean_fresh_scan_is_allowed_only_when_the_required_checks_ran(monkeypatch, tmp_path):
    _, pack = _fresh_scan(monkeypatch, tmp_path, {"worker.js": "1"})
    assert pack.sast.coverage_complete is (not ROLLBACK_BUILD)
    assert _verdict(pack) == ("NEEDS_REVIEW" if ROLLBACK_BUILD else "ALLOW")


UTF16_PAGE = "<html><body><script>eval('1')</script></body></html>".encode("utf-16")


def test_code_only_the_newer_inventory_finds_is_never_allowed(monkeypatch, tmp_path):
    """The page the v3 checks exist for: reviewed with or without those checks."""
    analysis, pack = _fresh_scan(monkeypatch, tmp_path, {"worker.js": "1", "page.html": UTF16_PAGE})
    assert _verdict(pack) == "NEEDS_REVIEW"
    if not ROLLBACK_BUILD:
        assert analysis["coverage"]["state"] == "partial"


LANGUAGE_LOADER = "chrome.scripting.executeScript({target, files: ['lang/' + code + '.js']})"


def test_a_computed_scripting_path_is_allowed_only_when_the_inventory_reads_it(monkeypatch, tmp_path):
    """The reference the v6 checks exist for: unaccounted without them, covered with them."""
    analysis, pack = _fresh_scan(
        monkeypatch, tmp_path, {"worker.js": LANGUAGE_LOADER, "lang/en.js": "1", "lang/fr.js": "2"}
    )
    assert _verdict(pack) == ("NEEDS_REVIEW" if ROLLBACK_BUILD else "ALLOW")
    if IMPLEMENTED >= 6:
        assert analysis["coverage"]["state"] == "complete"


def test_a_script_url_with_an_unknown_part_is_never_allowed(monkeypatch, tmp_path):
    """importScripts takes a URL, so a known folder and ending do not pin the file."""
    _, pack = _fresh_scan(
        monkeypatch, tmp_path, {"worker.js": "importScripts('lang/' + code + '.js')", "lang/en.js": "1"}
    )
    assert _verdict(pack) == "NEEDS_REVIEW"
