"""Test how synthetic provider replies affect the resolved verdict."""

import asyncio
import json
from copy import deepcopy
from unittest.mock import AsyncMock, MagicMock

import pytest
import requests

from extension_shield.api.payload_helpers import refresh_governance_decision, upgrade_legacy_payload
from extension_shield.api.provider_replay import PROVIDER_REVIEW_REASON
from extension_shield.core.analyzers import virustotal as vt
from extension_shield.core.analyzers.chromestats import ChromeStatsAnalyzer
from extension_shield.core.chromestats_downloader import ChromeStatsDownloader
from extension_shield.governance.decision_refresh import DECISION_VERSION, recompute_final_decision
from extension_shield.governance.signal_pack import SastSignalPack
from extension_shield.governance.tool_adapters import ChromeStatsAdapter, VirusTotalAdapter
from extension_shield.scoring.normalizers import normalize_chromestats
from extension_shield.workflow.governance_nodes import governance_node
from tests.scoring.utils import (
    add_network_analysis,
    add_vt_detections,
    add_webstore_stats,
    make_min_signal_pack,
    make_test_manifest,
)


def _vt_report(stats):
    digest = "0" * 64
    return vt.vt.Object.from_dict(
        {
            "type": "file",
            "id": digest,
            "attributes": {"sha256": digest, "last_analysis_stats": stats},
        }
    )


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


@pytest.mark.parametrize(
    "stats, completed, expected_verdict",
    [
        ({"timeout": 12, "failure": 8, "type-unsupported": 30}, 0, "NEEDS_REVIEW"),
        ({"undetected": 50}, 50, "ALLOW"),
        ({"malicious": 5, "undetected": 2, "timeout": 43}, 7, "BLOCK"),
    ],
)
def test_virustotal_engine_completion_controls_coverage(
    monkeypatch, tmp_path, stats, completed, expected_verdict
):
    """Fresh decisions and replay should use the same completed engine counts."""
    (tmp_path / "background.js").write_text("// inert fixture", encoding="utf-8")
    monkeypatch.setattr(vt, "_vt_hash_cache", {})
    monkeypatch.setattr(vt, "_get_vt_key_pool", lambda: vt._VTKeyPool(["synthetic"]))
    client = MagicMock()
    client.__enter__.return_value.get_object.return_value = _vt_report(stats)
    monkeypatch.setattr(vt.vt, "Client", lambda _: client)
    analyzer = vt.VirusTotalAnalyzer()
    analyzer.enabled = True
    raw = analyzer.analyze(str(tmp_path))
    pack = make_min_signal_pack()
    VirusTotalAdapter().adapt({"virustotal_analysis": raw}, pack)
    assert pack.virustotal.total_engines == completed
    if not completed:
        assert raw["summary"]["threat_level"] == "unknown"
    bundle = _governance_scan(monkeypatch, pack)
    assert bundle["decision"]["final_verdict"] == expected_verdict
    assert recompute_final_decision(bundle)["final_verdict"] == expected_verdict


def test_async_virustotal_uses_the_same_completed_engine_counts(monkeypatch):
    """The async lookup uses the same definition as the sync lookup."""
    monkeypatch.setattr(vt, "_vt_hash_cache", {})
    monkeypatch.setattr(vt, "_get_vt_key_pool", lambda: vt._VTKeyPool(["synthetic"]))
    client = MagicMock()
    client.__aenter__.return_value.get_object_async = AsyncMock(
        return_value=_vt_report({"undetected": 2, "type-unsupported": 25})
    )
    monkeypatch.setattr(vt.vt, "Client", lambda _: client)
    analyzer = vt.VirusTotalAnalyzer()
    analyzer.enabled = True
    raw = asyncio.run(analyzer._check_hash_virustotal("synthetic", max_wait=0))
    assert raw["detection_stats"]["total_engines"] == 2


@pytest.mark.parametrize(
    "malicious, undetected, completed, expected_verdict",
    [(0, 0, 0, "NEEDS_REVIEW"), (0, 50, 50, "ALLOW"), (5, 2, 7, "BLOCK")],
)
def test_adapting_legacy_file_results_counts_completed_outcomes(
    monkeypatch, malicious, undetected, completed, expected_verdict
):
    """A historical total can include failures even when all outcomes are saved."""
    raw = {
        "enabled": True,
        "files_analyzed": 1,
        "total_malicious": malicious,
        "total_suspicious": 0,
        "file_results": [
            {
                "virustotal": {
                    "found": True,
                    "detection_stats": {
                        "malicious": malicious,
                        "suspicious": 0,
                        "harmless": 0,
                        "undetected": undetected,
                        "total_engines": 50,
                    },
                },
            },
        ],
    }
    pack = make_min_signal_pack()
    VirusTotalAdapter().adapt({"virustotal_analysis": raw}, pack)
    assert pack.virustotal.total_engines == completed
    bundle = _governance_scan(monkeypatch, pack)
    assert bundle["decision"]["final_verdict"] == expected_verdict
    assert recompute_final_decision(bundle)["final_verdict"] == expected_verdict


def _cached_provider_report(monkeypatch, *, stats=None, independent_network=False):
    extension_id = "abcd" * 8
    pack = make_min_signal_pack(extension_id=extension_id)
    if stats is None:
        stats = {"malicious": 0, "suspicious": 0, "undetected": 0, "harmless": 0, "timeout": 50}
    add_vt_detections(pack, total_engines=50, malicious_count=stats.get("malicious", 0))
    pack.virustotal.undetected_count = stats.get("undetected", 0)
    pack.virustotal.files_analyzed = 1
    if independent_network:
        add_network_analysis(pack)
    bundle = _governance_scan(monkeypatch, pack)
    raw = {
        "enabled": True,
        "files_analyzed": 1,
        "files_found_in_vt": 1,
        "files_with_detections": int(stats.get("malicious", 0) > 0),
        "total_malicious": stats.get("malicious", 0),
        "total_suspicious": 0,
        "summary": {"threat_level": "malicious" if stats.get("malicious") else "clean"},
        "file_results": [
            {
                "file_path": "background.js",
                "virustotal": {
                    "found": True,
                    "detection_stats": {"total_engines": 50, **stats},
                },
            }
        ],
    }
    return {
        "extension_id": extension_id,
        "extension_name": "Synthetic provider fixture",
        "timestamp": "2026-12-04T12:00:00+00:00",
        "status": "completed",
        "manifest": make_test_manifest(),
        "governance_bundle": bundle,
        "scoring_v2": bundle["scoring_v2"],
        "report_view_model": {"scorecard": {"score": bundle["scoring_v2"]["overall_score"]}},
        "virustotal_analysis": raw,
    }


@pytest.mark.parametrize("decision_version", ["2.1.1", DECISION_VERSION])
def test_cached_report_rechecks_completed_outcomes(monkeypatch, decision_version):
    payload = _cached_provider_report(monkeypatch)
    saved = payload["governance_bundle"]["decision"]
    saved["decision_version"] = decision_version
    assert saved["final_verdict"] == "ALLOW"
    assert payload["scoring_v2"]["overall_score"] == 98

    upgraded = upgrade_legacy_payload(payload, payload["extension_id"])

    assert upgraded["final_verdict"] == "NEEDS_REVIEW"
    assert upgraded["scoring_v2"]["overall_score"] == 65
    assert any("Limited threat coverage" in reason for reason in upgraded["final_reasons"])
    assert upgraded["governance_bundle"]["decision"]["decision_version"] == DECISION_VERSION
    assert "replay_status" not in upgraded["governance_bundle"]["decision"]
    assert upgraded["report_view_model"]["scorecard"]["score"] == 65
    provider = upgraded["virustotal_analysis"]
    assert provider["files_found_in_vt"] == 0
    assert provider["summary"]["threat_level"] == "unknown"
    assert provider["file_results"][0]["virustotal"]["detection_stats"]["total_engines"] == 0
    first = deepcopy(upgraded)
    assert not refresh_governance_decision(upgraded)
    assert upgraded == first


@pytest.mark.parametrize(
    "stats,independent_network,expected,completed",
    [
        ({"undetected": 50}, False, "ALLOW", 50),
        ({"undetected": 20, "timeout": 30}, False, "ALLOW", 20),
        ({"malicious": 5, "undetected": 2, "timeout": 43}, False, "BLOCK", 7),
        ({"timeout": 50}, True, "ALLOW", 0),
    ],
)
def test_cached_file_outcomes_keep_valid_coverage_and_hard_gates(
    monkeypatch, stats, independent_network, expected, completed
):
    payload = _cached_provider_report(
        monkeypatch, stats=stats, independent_network=independent_network
    )
    bundle = payload["governance_bundle"]
    # Isolate the scoring gate from the higher-priority malware rulepack.
    bundle["facts"] = {}
    bundle["signals"] = []
    refresh_governance_decision(payload)
    bundle = payload["governance_bundle"]
    assert bundle["decision"]["final_verdict"] == expected
    assert bundle["decision"]["decision_version"] == DECISION_VERSION
    assert bundle["signal_pack"]["virustotal"]["total_engines"] == completed
    if expected == "BLOCK":
        assert bundle["decision"]["final_authority"] == "hard_gate"
        assert "5 of 7 engines" in bundle["decision"]["final_reasons"][0]
    else:
        assert bundle["scoring_v2"]["overall_score"] > 65


@pytest.mark.parametrize(
    "missing",
    [
        "file_results",
        "all_provider_data",
        "manifest",
        "signal_pack",
        "summary_conflicts_with_files",
        "detection_count_conflicts_with_files",
        "conflicting",
        "invalid_count",
    ],
)
def test_ambiguous_provider_reports_keep_qualified_historical_score(monkeypatch, missing):
    payload = _cached_provider_report(monkeypatch)
    if missing == "file_results":
        payload["virustotal_analysis"].pop("file_results")
    elif missing == "all_provider_data":
        payload.pop("virustotal_analysis")
    elif missing == "manifest":
        payload.pop("manifest")
    elif missing == "signal_pack":
        payload["governance_bundle"].pop("signal_pack")
    elif missing == "summary_conflicts_with_files":
        payload["virustotal_analysis"]["files_analyzed"] = 0
        payload["virustotal_analysis"]["files_found_in_vt"] = 1
        payload["virustotal_analysis"]["file_results"].clear()
    elif missing == "detection_count_conflicts_with_files":
        payload["virustotal_analysis"]["files_with_detections"] = 1
    elif missing == "invalid_count":
        payload["virustotal_analysis"]["file_results"][0]["virustotal"]["detection_stats"][
            "undetected"
        ] = True
    else:
        other = deepcopy(payload["virustotal_analysis"])
        other["file_results"][0]["virustotal"]["detection_stats"] = {"undetected": 50}
        payload["summary"] = {"virustotal_analysis": other}

    # A stale engine stamp must not cause the generic upgrader to invent a score.
    payload["scoring_v2"]["scoring_version"] = "2.1.0"
    for _ in range(2):
        upgrade_legacy_payload(payload, payload["extension_id"])
        decision = payload["governance_bundle"]["decision"]
        assert decision["final_verdict"] == "NEEDS_REVIEW"
        assert PROVIDER_REVIEW_REASON in decision["final_reasons"]
        assert decision["replay_status"] == "incomplete"
        assert "decision_version" not in decision
        assert payload["scoring_v2"]["overall_score"] == 98
        assert payload["report_view_model"]["scorecard"]["score"] == 98


def test_cached_provider_review_does_not_replay_organization_exceptions(monkeypatch):
    payload = _cached_provider_report(monkeypatch)
    payload["governance_bundle"]["decision"].update(
        final_authority="org_allow_exception", final_reasons=["synthetic confidential reason"]
    )
    for _ in range(2):
        refresh_governance_decision(payload)
        decision = payload["governance_bundle"]["decision"]
        assert decision["final_verdict"] == "NEEDS_REVIEW"
        assert decision["replay_status"] == "incomplete"
        assert PROVIDER_REVIEW_REASON in decision["final_reasons"]
        assert "synthetic confidential reason" not in json.dumps(payload)


@pytest.mark.parametrize("ambiguous,saved_report", [(False, True), (True, True), (False, False)])
def test_provider_decision_matches_public_cached_responses(
    monkeypatch, tmp_path, ambiguous, saved_report
):
    from fastapi.testclient import TestClient

    from extension_shield.api import main as api
    from extension_shield.api.database import Database

    payload = _cached_provider_report(monkeypatch)
    extension_id = payload["extension_id"]
    if ambiguous:
        payload["virustotal_analysis"].pop("file_results")
    if not saved_report:
        payload.pop("report_view_model")
    # Real storage serializes analysis and scoring into summary. Exercise its
    # promotion and hydration, including reads after complete replay is cached.
    db = Database(str(tmp_path / "synthetic.sqlite3"))
    monkeypatch.setattr(db, "_update_statistics", lambda: None)
    assert db.save_scan_result(payload)
    monkeypatch.setattr(api, "db", db)
    monkeypatch.setattr(api, "scan_results", {})
    monkeypatch.setattr(api, "_attach_store_status", lambda _: None)
    client = TestClient(api.app)

    def read(path):
        response = client.get(path)
        assert response.status_code == 200
        return response.json()

    detail_path = f"/api/scan/results/{extension_id}"
    detail = read(detail_path)
    recent = read("/api/recent?limit=1")["recent"][0]
    warm_detail = read(detail_path)
    api.scan_results.clear()
    bundle = read(f"/api/scan/enforcement_bundle/{extension_id}")
    cold_detail = read(detail_path)
    batch = client.post("/api/scan/batch-results", json={"extension_ids": [extension_id]})
    assert batch.status_code == 200
    pdf = MagicMock(enabled=True)
    pdf.generate_pdf.return_value = b"%PDF-synthetic"
    monkeypatch.setattr(api, "ReportGenerator", lambda: pdf)
    assert client.get(f"/api/scan/report/{extension_id}").status_code == 200
    pdf_input = pdf.generate_pdf.call_args.args[0]

    score = 98 if ambiguous else 65
    assert bundle["verdict"] == "NEEDS_REVIEW"
    assert bundle["bundle"]["scoring_v2"]["overall_score"] == score
    for view in (recent, detail, warm_detail, cold_detail, batch.json()[extension_id], pdf_input):
        assert view["final_verdict"] == "NEEDS_REVIEW"
        assert view["final_reasons"] == detail["final_reasons"]
        assert view["scoring_v2"]["overall_score"] == score
        decision = view["governance_bundle"]["decision"]
        if ambiguous:
            assert decision["replay_status"] == "incomplete"
            assert "decision_version" not in decision
        else:
            assert decision["decision_version"] == DECISION_VERSION
            assert view["virustotal_analysis"]["files_found_in_vt"] == 0
        if "risk_and_signals" in view:
            assert view["risk_and_signals"]["risk"] == score
    stored = db.get_scan_result(extension_id)["summary"]
    assert stored["scoring_v2"]["overall_score"] == 98
    assert stored["governance_bundle"]["scoring_v2"]["overall_score"] == 98
    assert stored["virustotal_analysis"]["files_found_in_vt"] == 1
    assert ("report_view_model" in stored) == saved_report


def test_file_fallback_replays_without_persisting_the_rebuild(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from extension_shield.api import main as api
    from extension_shield.api.database import Database

    payload = _cached_provider_report(monkeypatch)
    extension_id = payload["extension_id"]
    result_file = tmp_path / f"{extension_id}_results.json"
    saved = json.dumps(payload)
    result_file.write_text(saved, encoding="utf-8")
    db = Database(str(tmp_path / "synthetic.sqlite3"))
    monkeypatch.setattr(api, "db", db)
    monkeypatch.setattr(api, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(api, "scan_results", {})
    monkeypatch.setattr(api, "_attach_store_status", lambda _: None)
    client = TestClient(api.app)

    for _ in range(2):
        api.scan_results.clear()
        response = client.get(f"/api/scan/results/{extension_id}")
        assert response.status_code == 200
        data = response.json()
        assert data["final_verdict"] == "NEEDS_REVIEW"
        assert data["scoring_v2"]["overall_score"] == 65
        assert data["governance_bundle"]["decision"]["decision_version"] == DECISION_VERSION
        assert db.get_scan_result(extension_id) is None
    assert result_file.read_text(encoding="utf-8") == saved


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
    assert normalize_chromestats(pack.chromestats).confidence == 0.8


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
    for key in ("VIRUSTOTAL_API_KEY", "VIRUSTOTAL_API_KEYS", "CHROMESTATS_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    assert vt.VirusTotalAnalyzer().analyze("unused")["enabled"] is False
    assert ChromeStatsAnalyzer().analyze("unused")["enabled"] is False
    assert ChromeStatsDownloader().enabled is False
