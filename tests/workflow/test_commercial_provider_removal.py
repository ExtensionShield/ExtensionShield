"""Commercial scoring and replay with synthetic analyzer records."""

from copy import deepcopy
from datetime import datetime, timezone
import json
from unittest.mock import MagicMock

import pytest

from extension_shield.api.commercial_replay import INDEPENDENT_REVIEW
from extension_shield.api.payload_helpers import needs_rescan, refresh_governance_decision
from extension_shield.api.scoring_legacy import calculate_security_score
from extension_shield.core import extension_analyzer
from extension_shield.governance import tool_adapters
from extension_shield.governance.decision_refresh import DECISION_VERSION
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION, SignalPack
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.weights import get_weight_preset
from extension_shield.utils.mode import reset_feature_flags_cache
from extension_shield.workflow.governance_nodes import governance_node
from tests.scoring.utils import add_sast_findings, make_min_signal_pack, make_test_manifest
from tests.workflow import test_provider_evidence as historical

FIXED_TIME = datetime(2026, 11, 20, 12, tzinfo=timezone.utc)


@pytest.fixture
def mode(monkeypatch):
    def switch(value):
        monkeypatch.setenv("EXTSHIELD_MODE", value)
        reset_feature_flags_cache()

    yield switch
    reset_feature_flags_cache()


@pytest.mark.parametrize("runtime", ["oss", "cloud", "enterprise"])
def test_scan_never_calls_virustotal_with_credentials(monkeypatch, mode, tmp_path, runtime):
    import socket

    (tmp_path / "background.js").write_text("// synthetic")
    for key in ("VIRUSTOTAL_API_KEY", "VIRUSTOTAL_API_KEYS", "VT_API_KEY"):
        monkeypatch.setenv(key, "synthetic-key")
    mode(runtime)
    for name in (
        "PermissionsAnalyzer", "JavaScriptAnalyzer", "WebstoreAnalyzer", "EntropyAnalyzer",
        "ChromeStatsAnalyzer",
    ):
        replacement = MagicMock()
        replacement.return_value.analyze.return_value = {"ran": True}
        monkeypatch.setattr(extension_analyzer, name, replacement)
    connect = MagicMock(side_effect=AssertionError("unexpected network request"))
    monkeypatch.setattr(socket.socket, "connect", connect)
    analysis = extension_analyzer.ExtensionAnalyzer(str(tmp_path)).analyze()
    assert set(analysis) == {
        "permissions_analysis", "javascript_analysis", "webstore_analysis", "entropy_analysis",
        "chromestats_analysis",
    }
    assert all(result == {"ran": True} for result in analysis.values())
    connect.assert_not_called()


@pytest.mark.parametrize("archived", [
    {"enabled": True, "file_results": [], "total_malicious": 0},
    {"enabled": True, "total_malicious": 20, "total_suspicious": 12, "summary": {"threat_level": "malicious"}},
])
def test_workflow_scores_and_legacy_calculation_ignore_retired_analyzer_input(monkeypatch, archived):
    monkeypatch.setattr(
        tool_adapters, "SignalPack", lambda **kwargs: SignalPack(created_at=FIXED_TIME, **kwargs),
    )
    analysis = {"javascript_analysis": {"sast_findings": {"background.js": []}}}
    state = {
        "workflow_id": "synthetic-audit",
        "manifest_data": make_test_manifest(),
        "analysis_results": analysis,
    }
    control = governance_node(state).update["governance_bundle"]
    tagged = {**state, "analysis_results": {**analysis, "virustotal_analysis": archived}}
    observed = governance_node(tagged).update["governance_bundle"]

    assert calculate_security_score(tagged) == calculate_security_score(state)
    assert observed["signal_pack"] == control["signal_pack"]
    assert "virustotal" not in observed["signal_pack"]
    assert observed["scoring_v2"]["overall_score"] == control["scoring_v2"]["overall_score"] == 65
    for key in (
        "security_score", "privacy_score", "governance_score", "overall_confidence",
        "decision", "gate_results", "coverage_review_reasons",
    ):
        assert observed["scoring_v2"][key] == control["scoring_v2"][key]
    assert observed["decision"] == control["decision"]


def saved_report(monkeypatch, mode, complete_coverage=False, **kwargs):
    mode("oss")

    def fixed_pack(*args, **pack_kwargs):
        pack = make_min_signal_pack(*args, **pack_kwargs)
        pack.created_at = FIXED_TIME
        return pack

    monkeypatch.setattr(historical, "make_min_signal_pack", fixed_pack)
    report = historical._cached_provider_report(monkeypatch, **kwargs)
    report["manifest"]["version"] = "1.0.0"
    report["scoring_v2"]["scoring_version"] = "2.1.3"
    report["governance_bundle"]["decision"]["decision_version"] = "2.1.2"
    if complete_coverage:
        sast = report["governance_bundle"]["signal_pack"]["sast"]
        sast.update(
            coverage_state="complete", coverage_version=CODE_INVENTORY_VERSION, code_files=sast["files_scanned"], unanalyzed_files=0
        )
    return report


def decision(payload):
    return payload["governance_bundle"]["decision"]


UNRECORDED = "SAST coverage was not recorded"


@pytest.mark.parametrize(
    "case, options, expected_score, expected_verdict, expected_reason",
    [
        ("zero completed", {}, 65, "NEEDS_REVIEW", UNRECORDED),
        ("completed clean", {"stats": {"undetected": 50}}, 65, "NEEDS_REVIEW", UNRECORDED),
        # Network evidence alone no longer clears a scan; code coverage must be recorded.
        ("network covered", {"independent_network": True}, 65, "NEEDS_REVIEW", UNRECORDED),
        (
            "VirusTotal gate",
            {"stats": {"malicious": 5, "undetected": 45}, "independent_network": True},
            65,
            "NEEDS_REVIEW",
            UNRECORDED,
        ),
        ("complete code coverage", {"complete_coverage": True}, 100, "ALLOW", "Limited to the checks performed"),
        # Accepted regression (ADR 0002, 2026-12 exception): a block that only the
        # retired provider supported becomes ALLOW once code coverage is complete.
        (
            "VirusTotal-only block with complete code coverage",
            {"stats": {"malicious": 5, "undetected": 45}, "complete_coverage": True},
            100,
            "ALLOW",
            "Limited to the checks performed",
        ),
    ],
)
def test_fixed_time_commercial_replay_goldens(
    monkeypatch, mode, case, options, expected_score, expected_verdict, expected_reason
):
    report = saved_report(monkeypatch, mode, **options)
    if case == "zero completed":
        assert (report["scoring_v2"]["overall_score"], decision(report)["final_verdict"]) == (
            98,
            "ALLOW",
        )
    if case.startswith("VirusTotal"):
        assert decision(report)["final_verdict"] == "BLOCK"
    mode("cloud")
    refresh_governance_decision(report)
    scoring = report["scoring_v2"]
    assert scoring["overall_score"] == expected_score
    res = decision(report)
    assert res["final_verdict"] == expected_verdict
    assert res["decision_version"] == DECISION_VERSION
    assert "replay_status" not in res
    if expected_reason:
        assert any(expected_reason in reason for reason in res["final_reasons"])
    assert "virustotal_analysis" not in report
    assert "virustotal" not in report["governance_bundle"]["signal_pack"]
    assert "VT_MALWARE" not in [gate["gate_id"] for gate in scoring["gate_results"]]
    assert "VirusTotal" not in [factor["name"] for factor in scoring["security_layer"]["factors"]]
    assert scoring["scoring_version"] == "2.4.20"
    assert scoring["weights_version"] == "v2"
    refresh_governance_decision(report)
    assert decision(report) == res


@pytest.mark.parametrize(
    "incomplete", ["missing pack", "invalid pack", "conflicting pack", "conflicting manifest"]
)
def test_unverified_independent_inputs_have_no_current_score(monkeypatch, mode, incomplete):
    report = saved_report(monkeypatch, mode)
    report["overall_security_score"] = 98
    report["total_risk_score"] = 12
    if incomplete == "missing pack":
        report["governance_bundle"].pop("signal_pack")
    elif incomplete == "invalid pack":
        report["governance_bundle"]["signal_pack"]["sast"]["files_scanned"] = "invalid"
    elif incomplete == "conflicting pack":
        copy = deepcopy(report["governance_bundle"])
        copy["signal_pack"]["sast"]["files_scanned"] += 1
        report["summary"] = {"governance_bundle": copy}
    else:
        report["summary"] = {"manifest": {**report["manifest"], "version": "other"}}
    mode("cloud")
    for _ in range(2):
        refresh_governance_decision(report)
        assert decision(report)["final_verdict"] == "NEEDS_REVIEW"
        assert decision(report)["replay_status"] == "incomplete"
        assert INDEPENDENT_REVIEW in decision(report)["final_reasons"]
        assert report["scoring_v2"]["overall_score"] is None
        assert report["overall_security_score"] is None
        assert report["report_view_model"]["scorecard"]["score"] is None
        assert "total_risk_score" not in report
        assert "security_score" not in report["scoring_v2"]


def test_retired_provider_block_has_same_replay_as_control(monkeypatch, mode):
    control = saved_report(monkeypatch, mode, complete_coverage=True)
    blocked = saved_report(
        monkeypatch, mode, complete_coverage=True, stats={"malicious": 5, "undetected": 45}
    )
    blocked["final_verdict"] = "BLOCK"
    blocked["governance_bundle"]["decision"]["historical_block_review"] = True
    blocked["virustotalAnalysis"] = {"total_malicious": 5}
    blocked["summary"] = json.dumps({"governance_bundle": blocked["governance_bundle"]})
    mode("cloud")

    for _ in range(2):
        refresh_governance_decision(control)
        refresh_governance_decision(blocked)
        assert decision(blocked) == decision(control)
        assert decision(blocked)["final_verdict"] == "ALLOW"
        assert blocked["scoring_v2"] == control["scoring_v2"]
        assert "virustotalAnalysis" not in blocked


def test_weights_and_independent_coverage_controls(monkeypatch, mode):
    report = saved_report(monkeypatch, mode, independent_network=True)
    pack = SignalPack.model_validate(report["governance_bundle"]["signal_pack"])
    pack.permissions.has_broad_host_access = True
    mode("cloud")
    engine = ScoringEngine()
    assert engine.weights.layer_weights == {"security": 0.34, "privacy": 0.33, "governance": 0.33}
    assert engine.weights.version == "2.0.0"
    assert get_weight_preset("v1") == engine.weights
    assert engine.weights.security_weights == pytest.approx(
        {
            name: weight / 0.85
            for name, weight in {
                "SAST": 0.30, "Obfuscation": 0.15, "Manifest": 0.10,
                "ChromeStats": 0.10, "Webstore": 0.10, "Maintenance": 0.10,
            }.items()
        }
    )
    pack.sast.files_scanned = 0
    first = engine.calculate_scores(pack, report["manifest"], as_of=FIXED_TIME)
    assert first.overall_score == 80
    assert first.decision.value == "NEEDS_REVIEW"
    assert first.coverage_review_reasons == ["SAST coverage missing; score capped at 80"]
    pack = SignalPack.model_validate({**pack.model_dump(), "virustotal": {"malicious_count": 9}})
    clean = engine.calculate_scores(pack, report["manifest"], as_of=FIXED_TIME)
    first_snapshot = first.model_dump_for_api()
    clean_snapshot = clean.model_dump_for_api()
    first_snapshot.pop("created_at")
    clean_snapshot.pop("created_at")
    assert first_snapshot == clean_snapshot


@pytest.mark.parametrize("missing_pack, retired_reason", [(False, False), (True, False), (True, True)])
def test_independent_hard_block_is_never_cleared_by_unverified_inputs(
    monkeypatch, mode, missing_pack, retired_reason
):
    report = saved_report(monkeypatch, mode, stats={"malicious": 5, "undetected": 45})
    bundle = report["governance_bundle"]
    pack = SignalPack.model_validate(bundle["signal_pack"])
    add_sast_findings(pack, n=3, severity="CRITICAL")
    engine = ScoringEngine()
    engine.calculate_scores(pack, report["manifest"], as_of=FIXED_TIME)
    independent_gate = next(
        gate for gate in engine.get_gate_results() if gate.gate_id == "CRITICAL_SAST"
    )
    assert independent_gate.decision == "BLOCK"
    saved_reasons = independent_gate.reasons
    expected_reason = saved_reasons[0]
    if retired_reason:
        saved_reasons = [f"{expected_reason} (formerly shown alongside VirusTotal)"]
        expected_reason = "A stored baseline security gate requires blocking."
    bundle["scoring_v2"]["gate_results"].append(
        {
            "gate_id": independent_gate.gate_id,
            "decision": independent_gate.decision,
            "triggered": independent_gate.triggered,
            "confidence": independent_gate.confidence,
            "reasons": saved_reasons,
        }
    )
    bundle["signal_pack"] = pack.model_dump(mode="json")
    if missing_pack:
        bundle.pop("signal_pack")
    mode("cloud")
    for _ in range(2):
        refresh_governance_decision(report)
        result = decision(report)
        assert not any("VirusTotal" in reason for reason in result["final_reasons"])
        assert (result.get("replay_status") == "incomplete") is missing_pack
        if missing_pack:
            # No verdict from the saved gate: never ALLOW, not served, rescanned.
            assert result["final_verdict"] == "NEEDS_REVIEW"
            assert result["final_authority"] == "rescan_required"
            assert needs_rescan(report)
            assert report["scoring_v2"]["overall_score"] is None
        else:
            assert result["final_verdict"] == "BLOCK"
            assert result["final_authority"] == "table_violation"
            assert expected_reason in result["final_reasons"]


@pytest.mark.parametrize("independent_block", [False, True])
def test_legacy_provider_rules_and_saved_provider_conflicts_do_not_affect_replay(
    monkeypatch, mode, independent_block
):
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    bundle = report["governance_bundle"]
    bundle["facts"]["security_findings"]["virustotal_threat_level"] = "malicious"
    bundle["facts"]["security_findings"]["virustotal_malicious_count"] = 10
    bundle["context"]["rulepacks"] = ["CWS_LIMITED_USE", "ENTERPRISE_GOV_BASELINE"]
    if independent_block:
        bundle["context"]["rulepacks"].append("PROTECTED_SERVICE_AUTOMATION")
        bundle["signals"]["signals"].extend(
            [{"type": "PROTECTED_SERVICE_DOMAIN"}, {"type": "CREDENTIAL_CAPTURE"}]
        )
    bundle["decision"].update(final_verdict="BLOCK", final_authority="baseline_governance")
    other = deepcopy(bundle)
    other["signal_pack"]["virustotal"] = {"invalid": "obsolete provider snapshot"}
    other["signal_pack"]["virusTotalAnalysis"] = {"total_malicious": 10}
    other["signal_pack"]["evidence"].append({"tool_name": "VirusTotal", "evidence_id": "vt:malicious:10"})
    other["facts"]["security_findings"]["virustotal_malicious_count"] = 100
    report["summary"] = {"governance_bundle": other}
    mode("cloud")
    refresh_governance_decision(report)
    result = decision(report)
    assert result["final_verdict"] == ("BLOCK" if independent_block else "ALLOW")
    assert "replay_status" not in result
    if independent_block:
        assert result["final_authority"] == (
            "table_violation"
        )
        assert any(
            "captures government-portal credentials" in reason for reason in result["final_reasons"]
        )
    assert not any("malware" in reason.lower() for reason in result["final_reasons"])
    rule_ids = {
        rule["rule_id"] for rule in report["governance_bundle"]["rule_results"]["rule_results"]
    }
    assert "CWS_LIMITED_USE::R10" not in rule_ids
    assert "ENTERPRISE_GOV_BASELINE::R8" not in rule_ids
    assert "CWS_LIMITED_USE::R1" in rule_ids


@pytest.mark.parametrize("ambiguous", [False, True])
def test_commercial_views_share_decision_and_leave_storage_unchanged(
    monkeypatch, mode, tmp_path, ambiguous
):
    from fastapi.testclient import TestClient

    from extension_shield.api import main as api
    from extension_shield.api.database import Database

    report = saved_report(monkeypatch, mode)
    if ambiguous:
        report["governance_bundle"].pop("signal_pack")
    report["extension_name"] = "Fixture 東京"
    extension_id = report["extension_id"]
    db = Database(str(tmp_path / "commercial.sqlite3"))
    assert db.save_scan_result(report)
    original = db.get_scan_result(extension_id)
    mode("cloud")
    monkeypatch.setenv("AUTH_ENABLED", "false")
    reset_feature_flags_cache()
    monkeypatch.setattr(api, "db", db)
    monkeypatch.setattr(api, "scan_results", {})
    monkeypatch.setattr(api, "_attach_store_status", lambda _: None)
    client = TestClient(api.app)

    if ambiguous:
        # Saved without its signal pack: no route serves it, and nothing is written.
        for path in ("results", "enforcement_bundle", "report"):
            assert client.get(f"/api/scan/{path}/{extension_id}").status_code == 404
        assert client.get("/api/recent?limit=1").json()["recent"] == []
        batch = client.post("/api/scan/batch-results", json={"extension_ids": [extension_id]})
        assert batch.json()[extension_id] == {"_st": "not_found"}
        assert db.get_scan_result(extension_id) == original
        return

    def read(path):
        response = client.get(path)
        assert response.status_code == 200
        return response

    detail_path = f"/api/scan/results/{extension_id}"
    detail = read(detail_path).json()
    warm_detail = read(detail_path).json()
    recent = read("/api/recent?limit=1").json()["recent"][0]
    api.scan_results.clear()
    batch = client.post("/api/scan/batch-results", json={"extension_ids": [extension_id]})
    assert batch.status_code == 200
    enforcement = read(f"/api/scan/enforcement_bundle/{extension_id}").json()
    assert enforcement["verdict"] == "NEEDS_REVIEW"
    pdf = api.ReportGenerator()
    generate = MagicMock(wraps=pdf.generate_pdf)
    monkeypatch.setattr(pdf, "generate_pdf", generate)
    monkeypatch.setattr(api, "ReportGenerator", lambda: pdf)
    response = read(f"/api/scan/report/{extension_id}")
    assert response.content.startswith(b"%PDF")
    assert "filename*=UTF-8" in response.headers["content-disposition"]
    pdf_input = generate.call_args.args[0]

    expected_score = None if ambiguous else 65
    expected_decision = decision(detail)
    assert expected_decision["final_verdict"] == "NEEDS_REVIEW"
    assert (expected_decision.get("replay_status") == "incomplete") is ambiguous
    for view in (detail, warm_detail, recent, batch.json()[extension_id], pdf_input):
        assert decision(view) == expected_decision
        assert view["scoring_v2"]["overall_score"] == expected_score
        assert view["final_reasons"] == expected_decision["final_reasons"]
        assert "virustotal_analysis" not in view
    assert enforcement["bundle"]["decision"] == expected_decision
    assert enforcement["bundle"]["scoring_v2"]["overall_score"] == expected_score
    for view in (detail, warm_detail, recent, batch.json()[extension_id]):
        assert view["risk_and_signals"]["risk"] == expected_score
        if ambiguous:
            assert view["risk_and_signals"]["signals"] == {}
    assert db.get_scan_result(extension_id) == original


def test_saved_file_omits_retired_prose_and_nested_evidence(monkeypatch, mode, tmp_path):
    from fastapi.testclient import TestClient

    from extension_shield.api import main as api

    report = saved_report(monkeypatch, mode, independent_network=True)
    mode("cloud")
    refresh_governance_decision(report)
    expected = deepcopy(decision(report))
    report["report_view_model"]["highlights"]["what_to_watch"] = [
        "Flagged by antivirus engines", "Review host permissions",
    ]
    report["report_view_model"]["evidence"] = {
        "virustotalAnalysis": {"total_malicious": 5},
        "analyzer_rows": [{"name": "Antivirus scan"}, {"name": "SAST"}],
    }
    report["executive_summary"] = {"summary": "Virus Total flagged this extension"}
    report["manifest"]["description"] = "Publisher documentation mentions VirusTotal."
    report["governance_bundle"]["evidence_index"] = {"evidence": {
        "historical": {"provenance": "VirusTotal: 5/50 malicious"},
        "independent": {"provenance": "SAST: synthetic finding"},
    }}
    report["governance_bundle"]["rule_results"]["rule_results"].append({
        "rule_id": "CWS_LIMITED_USE::R10", "name": "Malware / Adware Detection",
    })
    report["summary"] = json.dumps({"governance_bundle": report["governance_bundle"]})

    extension_id = report["extension_id"]
    result_file = tmp_path / f"{extension_id}_results.json"
    original = json.dumps(report)
    result_file.write_text(original)
    monkeypatch.setattr(api, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(api, "scan_results", {})
    monkeypatch.setattr(api.db, "get_scan_result", lambda _: None)
    monkeypatch.setattr(api, "_attach_store_status", lambda _: None)

    client = TestClient(api.app)
    response = client.get(f"/api/scan/results/{extension_id}")
    assert response.status_code == 200
    served = response.json()
    assert decision(served) == expected
    assert served["manifest"]["description"] == report["manifest"]["description"]
    display = served["report_view_model"]
    assert display["highlights"]["what_to_watch"] == ["Review host permissions"]
    assert display["evidence"] == {"analyzer_rows": [{"name": "SAST"}]}
    assert not served["executive_summary"]

    enforcement = client.get(f"/api/scan/enforcement_bundle/{extension_id}").json()["bundle"]
    assert enforcement["decision"] == expected
    assert set(enforcement["evidence_index"]["evidence"]) == {"independent"}
    assert all(rule["rule_id"] != "CWS_LIMITED_USE::R10" for rule in enforcement["rule_results"]["rule_results"])
    assert result_file.read_text() == original


def test_api_and_pdf_preserve_mixed_sast_filenames(monkeypatch, mode, tmp_path):
    from fastapi.testclient import TestClient
    from reportlab import rl_config

    from extension_shield.api import main as api

    mode("oss")
    extension_id = "a" * 32
    filenames = ("background.js", "virus-total-client.js")
    sast_findings = {
        path: [{
            "check_id": "synthetic.independent-finding",
            "start": {"line": line},
            "extra": {"severity": "ERROR", "message": "Independent code finding"},
        }]
        for line, path in enumerate(filenames, start=1)
    }
    sast_results = {"sast_findings": sast_findings}
    manifest = make_test_manifest()
    bundle = governance_node({
        "workflow_id": extension_id,
        "manifest_data": manifest,
        "analysis_results": {"javascript_analysis": sast_results},
    }).update["governance_bundle"]
    bundle["signal_pack"]["virustotal"] = {"malicious_count": 5}
    bundle["evidence_index"]["evidence"]["vt:detection:archived"] = {"tool_name": "VirusTotal"}
    retired_facts = {
        "virustotal_findings": [{"file_path": "archive.js"}],
        "virustotal_malicious_count": 5,
        "virustotal_threat_level": "malicious",
    }
    bundle["facts"]["security_findings"].update(retired_facts)
    retired_claim = "Flagged by antivirus engines"
    report = {
        "extension_id": extension_id,
        "extension_name": "Synthetic SAST report",
        "status": "completed",
        "manifest": manifest,
        "governance_bundle": bundle,
        "sast_results": sast_results,
        "virustotal_analysis": {"total_malicious": 5},
        "report_view_model": {"evidence": {
            "virustotalAnalysis": {"total_malicious": 5},
            "notes": [retired_claim, "Independent code analysis"],
        }},
    }
    (tmp_path / f"{extension_id}_results.json").write_text(json.dumps(report))
    monkeypatch.setattr(api, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(api, "scan_results", {})
    monkeypatch.setattr(api.db, "get_scan_result", lambda _: None)
    monkeypatch.setattr(api, "_attach_store_status", lambda _: None)
    # Keep the actual PDF text operators readable without a PDF parser dependency.
    monkeypatch.setattr(rl_config, "pageCompression", 0)

    client = TestClient(api.app)
    pdf = client.get(f"/api/scan/report/{extension_id}")
    detail = client.get(f"/api/scan/results/{extension_id}")
    assert pdf.status_code == detail.status_code == 200
    assert pdf.content.startswith(b"%PDF")
    served = detail.json()
    assert served["sast_results"]["sast_findings"] == sast_findings
    for path in filenames:
        assert f"({path})".encode() in pdf.content
    served_bundle = served["governance_bundle"]
    assert served_bundle["signal_pack"]["sast"]["raw_findings"] == {path: 1 for path in filenames}
    assert "virustotal_analysis" not in served
    assert "virustotal" not in served_bundle["signal_pack"]
    assert "vt:detection:archived" not in served_bundle["evidence_index"]["evidence"]
    assert retired_facts.keys().isdisjoint(served_bundle["facts"]["security_findings"])
    assert served["report_view_model"]["evidence"] == {"notes": ["Independent code analysis"]}
    assert retired_claim.encode() not in pdf.content


def test_pack_saved_before_coverage_recording_replays_completely_in_review(monkeypatch, mode):
    report = saved_report(monkeypatch, mode)
    sast = report["governance_bundle"]["signal_pack"]["sast"]
    for key in ("coverage_state", "code_files", "unanalyzed_files", "unanalyzed_examples"):
        sast.pop(key)
    mode("cloud")
    refresh_governance_decision(report)
    res = decision(report)
    assert "replay_status" not in res
    assert res["final_verdict"] == "NEEDS_REVIEW"
    assert report["scoring_v2"]["overall_score"] == 65
    assert any(UNRECORDED in reason for reason in res["final_reasons"])


def test_allow_from_an_older_code_inventory_replays_in_review(monkeypatch, mode):
    """An ALLOW saved with inventory v1 coverage is not shown as current until a rescan."""
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    assert decision(report)["final_verdict"] == "ALLOW"
    report["governance_bundle"]["signal_pack"]["sast"].pop("coverage_version")
    mode("cloud")
    refresh_governance_decision(report)
    res = decision(report)
    assert res["final_verdict"] == "NEEDS_REVIEW"
    assert report["scoring_v2"]["overall_score"] == 65
    assert any("older code inventory" in reason for reason in res["final_reasons"])
