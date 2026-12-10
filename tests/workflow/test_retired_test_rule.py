"""The retired `test.import_scripts` rule must not block, fresh or on replay."""

from pathlib import Path

import pytest
import yaml

from extension_shield.api.payload_helpers import needs_rescan, refresh_governance_decision
from extension_shield.core.analyzers.sast import BUNDLED_RULES_PATH
from extension_shield.governance.decision_refresh import DECISION_VERSION
from extension_shield.governance.signal_pack import SastFindingNormalized, SignalPack
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.gates import PM_REMOTE_CODE_REASON
from tests.workflow.test_commercial_provider_removal import (  # noqa: F401  (mode is a fixture)
    FIXED_TIME, decision, mode, saved_report,
)

RETIRED = "src.extension_shield.config.test.import_scripts"
REMOTE = "src.extension_shield.config.banking.remote.dynamic_script_loading"


def _finding(check_id, severity="INFO"):
    return SastFindingNormalized(
        check_id=check_id, file_path="sw.js", line_number=3, severity=severity,
        message="synthetic", code_snippet='importScripts("libs/a.js")',
    )


def _gate(engine, gate_id):
    return next(gate for gate in engine.get_gate_results() if gate.gate_id == gate_id)


def _report_with(monkeypatch, mode, check_ids, saved_reasons=(PM_REMOTE_CODE_REASON,)):
    """A complete-coverage saved report whose PURPOSE_MISMATCH gate blocked."""
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    bundle = report["governance_bundle"]
    pack = SignalPack.model_validate(bundle["signal_pack"])
    pack.sast.deduped_findings = [_finding(check_id) for check_id in check_ids]
    bundle["signal_pack"] = pack.model_dump(mode="json")
    bundle["scoring_v2"]["gate_results"] = [{
        "gate_id": "PURPOSE_MISMATCH", "decision": "BLOCK", "triggered": True,
        "confidence": 0.9, "reasons": list(saved_reasons),
    }]
    bundle["scoring_v2"]["decision"] = "BLOCK"
    bundle["decision"].update(final_verdict="BLOCK", final_authority="hard_gate")
    mode("cloud")
    return report


def test_bundled_rules_have_no_test_namespace():
    rules = yaml.safe_load(Path(BUNDLED_RULES_PATH).read_text())["rules"]
    assert len(rules) == 38
    assert not [rule["id"] for rule in rules if rule["id"].startswith("test.")]
    assert not [rule["id"] for rule in rules if rule.get("metadata", {}).get("category") == "test"]


@pytest.mark.parametrize("check_id, blocks", [(RETIRED, False), ("test.import_scripts", False), (REMOTE, True)])
def test_purpose_mismatch_ignores_the_retired_rule(monkeypatch, mode, check_id, blocks):
    report = saved_report(monkeypatch, mode, complete_coverage=True)
    pack = SignalPack.model_validate(report["governance_bundle"]["signal_pack"])
    pack.sast.deduped_findings = [_finding(check_id)]
    engine = ScoringEngine()
    engine.calculate_scores(pack, report["manifest"], as_of=FIXED_TIME)
    gate = _gate(engine, "PURPOSE_MISMATCH")
    assert (gate.decision == "BLOCK") is blocks
    assert (PM_REMOTE_CODE_REASON in gate.reasons) is blocks


def test_saved_block_from_the_retired_rule_is_withdrawn_on_replay(monkeypatch, mode):
    control = saved_report(monkeypatch, mode, complete_coverage=True)
    pack = SignalPack.model_validate(control["governance_bundle"]["signal_pack"])
    pack.sast.deduped_findings = [_finding(RETIRED)]
    control["governance_bundle"]["signal_pack"] = pack.model_dump(mode="json")
    blocked = _report_with(monkeypatch, mode, [RETIRED])
    for _ in range(2):
        refresh_governance_decision(control)
        refresh_governance_decision(blocked)
        result = decision(blocked)
        assert result["final_verdict"] != "BLOCK"
        assert result == decision(control)
        assert result["decision_version"] == DECISION_VERSION
        assert PM_REMOTE_CODE_REASON not in result["final_reasons"]


@pytest.mark.parametrize("case", ["valid remote-code finding", "another saved reason", "no saved findings"])
def test_saved_block_is_never_withdrawn_when_the_retired_rule_does_not_explain_it(
    monkeypatch, mode, case
):
    if case == "valid remote-code finding":
        report = _report_with(monkeypatch, mode, [RETIRED, REMOTE])
    elif case == "another saved reason":
        report = _report_with(
            monkeypatch, mode, [RETIRED],
            saved_reasons=(PM_REMOTE_CODE_REASON, "Captures keystrokes and transmits them externally"),
        )
    else:
        report = _report_with(monkeypatch, mode, [RETIRED])
        report["governance_bundle"].pop("signal_pack")
    for _ in range(2):
        refresh_governance_decision(report)
        result = decision(report)
        if case == "valid remote-code finding":
            # A complete replay: the table blocks it again.
            assert result["final_verdict"] == "BLOCK"
            assert result["final_authority"] == "table_violation"
            assert PM_REMOTE_CODE_REASON in result["final_reasons"]
        else:
            # The saved evidence does not reproduce the saved block. It is not
            # withdrawn: the saved gate keeps it, and the report needs a rescan.
            assert result["final_verdict"] == "BLOCK"
            assert result["final_authority"] == "hard_gate"
            assert PM_REMOTE_CODE_REASON in result["final_reasons"]
            assert not needs_rescan(report) and report["rescan_needed"] is True
