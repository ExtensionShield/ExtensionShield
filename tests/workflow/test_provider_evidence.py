"""Offline regression coverage for ChromeStats and saved report fixtures."""

from unittest.mock import MagicMock

import pytest
import requests

from extension_shield.core.analyzers.chromestats import ChromeStatsAnalyzer
from extension_shield.core.chromestats_downloader import ChromeStatsDownloader
from extension_shield.governance.signal_pack import SastSignalPack
from extension_shield.governance.tool_adapters import ChromeStatsAdapter
from extension_shield.scoring.normalizers import normalize_chromestats
from extension_shield.workflow.governance_nodes import governance_node
from tests.scoring.utils import add_network_analysis, add_webstore_stats, make_min_signal_pack, make_test_manifest


def _governance_scan(monkeypatch, review_pack):
    review_pack.sast = SastSignalPack(files_scanned=12, confidence=0.9)
    add_webstore_stats(
        review_pack, installs=500_000, rating_avg=4.8, rating_count=5000, has_privacy_policy=True
    )
    monkeypatch.setattr(
        "extension_shield.workflow.governance_nodes.SignalPackBuilder.build",
        lambda *args, **kwargs: review_pack,
    )
    state = {"workflow_id": "provider-test", "manifest_data": make_test_manifest()}
    return governance_node(state).update["governance_bundle"]


def _cached_provider_report(monkeypatch, *, stats=None, independent_network=False):
    extension_id = "abcd" * 8
    pack = make_min_signal_pack(extension_id=extension_id)
    if independent_network:
        add_network_analysis(pack)
    bundle = _governance_scan(monkeypatch, pack)
    stats = stats or {"timeout": 50}
    malicious = stats.get("malicious", 0)
    covered = stats.get("undetected", 0)
    bundle["signal_pack"]["virustotal"] = {
        "enabled": True, "total_engines": 50, "malicious_count": malicious,
        "undetected_count": covered, "files_analyzed": 1,
    }
    historical_score = 77 if malicious else 98
    reasons = ["Retired provider classified this file"] if malicious else ["Saved checks passed"]
    verdict = "BLOCK" if malicious else "ALLOW"
    bundle["scoring_v2"].update(
        overall_score=historical_score, decision=verdict, scoring_version="2.1.3",
        weights_version="v1",
    )
    if malicious:
        bundle["scoring_v2"]["gate_results"].append({
            "gate_id": "VT_MALWARE", "decision": "BLOCK", "triggered": True,
            "confidence": 0.95, "reasons": reasons,
        })
    bundle["decision"].update(
        final_verdict=verdict, final_reasons=reasons,
        final_authority="hard_gate" if malicious else "score_pass",
        decision_version="2.1.2",
    )
    return {
        "extension_id": extension_id,
        "extension_name": "Synthetic provider fixture",
        "timestamp": "2026-12-04T12:00:00+00:00",
        "status": "completed",
        "manifest": make_test_manifest(),
        "governance_bundle": bundle,
        "scoring_v2": bundle["scoring_v2"],
        "report_view_model": {"scorecard": {"score": historical_score}},
        "virustotal_analysis": {"enabled": True, "file_results": [{
            "file_path": "background.js",
            "virustotal": {"found": True, "detection_stats": stats},
        }]},
    }


@pytest.mark.parametrize("response", ["quota", "metadata_only"])
def test_chromestats_unavailable_adds_no_scored_evidence(monkeypatch, response):
    """An HTTP 429 or a listing-only reply has no ChromeStats factor confidence."""
    monkeypatch.setenv("CHROMESTATS_API_KEY", "synthetic")
    reply = requests.Response()
    reply.status_code = 429 if response == "quota" else 200
    monkeypatch.setattr(reply, "json", lambda: {"version": "1.0"})
    monkeypatch.setattr("extension_shield.utils.http_safety.safe_get", lambda *_, **__: reply)
    raw = ChromeStatsAnalyzer().analyze("unused", metadata={"extension_id": "synthetic"})
    pack = make_min_signal_pack()
    ChromeStatsAdapter().adapt({"chromestats_analysis": raw}, pack)
    assert not pack.chromestats.enabled
    assert normalize_chromestats(pack.chromestats).confidence == 0


def test_chromestats_preserves_explicit_zero_with_missing_reputation_fields(monkeypatch):
    """A real zero risk result is valid without an observed rating or account age."""
    monkeypatch.setenv("CHROMESTATS_API_KEY", "synthetic")
    analyzer = ChromeStatsAnalyzer()
    monkeypatch.setattr(
        analyzer,
        "_make_api_request",
        lambda *_, **__: {"risk": {"riskImpact": 0, "riskLikelihood": 0}},
    )
    raw = analyzer.analyze("unused", metadata={"extension_id": "synthetic"})
    pack = make_min_signal_pack()
    ChromeStatsAdapter().adapt({"chromestats_analysis": raw}, pack)
    assert pack.chromestats.enabled
    assert pack.chromestats.total_risk_score == 0
    # No version on either side, so the result is not tied to what was scanned.
    assert pack.chromestats.version_match is None
    assert normalize_chromestats(pack.chromestats).confidence == 0.6


def test_chromestats_adapter_rejects_enabled_error_from_old_payload():
    """Reconstructing signals from a legacy error does not make it valid evidence."""
    pack = make_min_signal_pack()
    ChromeStatsAdapter().adapt(
        {"chromestats_analysis": {"enabled": True, "error": "unavailable", "total_risk_score": 0}},
        pack,
    )
    assert normalize_chromestats(pack.chromestats).confidence == 0


def test_pausing_provider_credentials_uses_existing_disabled_paths(monkeypatch):
    """Leaving provider keys unset disables lookups and the ChromeStats download fallback."""
    monkeypatch.delenv("CHROMESTATS_API_KEY", raising=False)
    assert ChromeStatsAnalyzer().analyze("unused")["enabled"] is False
    assert ChromeStatsDownloader().enabled is False
