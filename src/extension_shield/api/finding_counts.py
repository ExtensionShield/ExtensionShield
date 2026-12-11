"""Finding counts served as `total_findings` and `total_risk_score`.

These count analyzer findings; they are not the retired 0 to 100 score and decide
nothing. Moved unchanged from the removed pre-V2 scoring module (phase 7.5).
"""

from __future__ import annotations

from extension_shield.workflow.state import WorkflowState


def count_total_findings(state: WorkflowState) -> int:
    """Count total security findings including unreasonable permissions."""
    analysis_results = state.get("analysis_results", {}) or {}
    javascript_analysis = analysis_results.get("javascript_analysis", {})
    total = 0
    if javascript_analysis:
        sast_findings = javascript_analysis.get("sast_findings", {})
        for findings_list in sast_findings.values():
            if findings_list is not None:
                total += len(findings_list)
    permissions_analysis = analysis_results.get("permissions_analysis", {}) or {}
    permissions_details = (
        permissions_analysis.get("permissions_details")
        if isinstance(permissions_analysis, dict)
        else None
    )
    if not isinstance(permissions_details, dict):
        permissions_details = {}
    for _, perm_analysis in permissions_details.items():
        # Tri-state (D4): only CONFIRMED-unreasonable (False) is a finding;
        # None = analysis unavailable, not unreasonable, so it must not be counted.
        if perm_analysis.get("is_reasonable") is False:
            total += 1
    return total


def calculate_total_risk_score(state: WorkflowState) -> int:
    """Calculate total risk score from SAST findings."""
    analysis_results = state.get("analysis_results", {}) or {}
    javascript_analysis = analysis_results.get("javascript_analysis", {})
    js_analysis = []
    if javascript_analysis and isinstance(javascript_analysis, dict):
        sast_findings = javascript_analysis.get("sast_findings", {})
        for findings_list in sast_findings.values():
            js_analysis.extend(findings_list)
    elif isinstance(javascript_analysis, list):
        js_analysis = javascript_analysis
    severity_scores = {
        "CRITICAL": 10, "HIGH": 8, "ERROR": 5,
        "MEDIUM": 5, "WARNING": 1, "INFO": 0,
    }
    total_score = 0
    for finding in js_analysis:
        severity = finding.get("extra", {}).get("severity", "INFO")
        total_score += severity_scores.get(severity, 0)
    return total_score
