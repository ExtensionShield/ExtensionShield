"""Recognize and filter retired provider data in archived reports."""

import re

_RETIRED_IDS = {
    "CWS_LIMITED_USE::R10", "ENTERPRISE_GOV_BASELINE::R8",
    "VT_MALWARE", "VIRUSTOTAL_HIT", "F_VIRUSTOTAL_CONSENSUS",
    "broad_access_with_vt_detection", "ENT_SEC_003", "ENTERPRISE_GOV_BASELINE::GUIDE_5",
}
_RETIRED_NAMES = (
    "VirusTotal", "Antivirus scan", "Malware / Adware Detection", "Known Malware Detected",
    "Malware Scan", "Malware scan (VirusTotal)", "Malware Free",
)
# Match complete historical field names across snake case and camel case.
_RETIRED_FIELD = re.compile(
    r"virus[\s_.-]*total"
    r"(?:[\s_.-]*(?:analysis|findings|malicious[\s_.-]*count|threat[\s_.-]*level))?",
    re.IGNORECASE,
)
_RETIRED_CLAIM = re.compile(
    r"virus[\s_.-]*total|\bVT_MALWARE\b|\bantivirus (?:engines?|flags?|scan(?: results)?)\b|"
    r"\b(?:known malware (?:signature )?detected|malware/adware detected|malware free)\b",
    re.IGNORECASE,
)
_REPORT_COPY_FIELDS = {
    "executive_summary", "consumer_insights", "consumerInsights", "consumer_summary",
    "unified_summary", "layer_details", "layerDetails", "governance_report", "rule_results",
    "highlights", "scorecard", "impact_cards", "impact_analysis", "privacy_snapshot",
    "privacy_compliance", "raw", "summary", "error", "governance_error", "report_view_model",
}
_SOURCE_FIELDS = {"manifest", "metadata", "meta", "store_listing", "webstore_metadata"}
_SAST_FILE_MAPS = {"sast_findings", "sastFindings", "raw_findings"}


def mentions_retired_provider(text):
    return isinstance(text, str) and (
        _RETIRED_CLAIM.search(text) is not None or text.strip().lower() == "0 flags"
    )


def is_retired_evidence(value, *, named=False):
    if isinstance(value, str):
        return value in _RETIRED_IDS or value.startswith(
            ("vt:detection:", "vt:malicious:", "vt:suspicious:")
        )
    if not isinstance(value, dict):
        return False
    return (
        any(is_retired_evidence(value.get(field)) for field in (
            "gate_id", "type", "rule_id", "factor_id", "citation_id", "evidence_id",
        ))
        or mentions_retired_provider(value.get("tool_name"))
        or (named and any(value.get(field) in _RETIRED_NAMES for field in ("name", "label")))
        or mentions_retired_provider(value.get("provenance"))
    )


def strip_retired_provider(value, *, prose=False):
    """Strip retired evidence and generated claims from copies of stored reports."""
    if isinstance(value, dict):
        stripped = {}
        for key, child in value.items():
            if key in _SAST_FILE_MAPS and isinstance(child, dict):
                # Outer keys in these maps are file paths.
                stripped[key] = {
                    path: strip_retired_provider(findings) for path, findings in child.items()
                }
                continue
            if (
                (isinstance(key, str) and _RETIRED_FIELD.fullmatch(key))
                or is_retired_evidence(key)
                or (isinstance(child, dict) and is_retired_evidence(child))
                or ((prose or key in _REPORT_COPY_FIELDS) and mentions_retired_provider(child))
            ):
                continue
            stripped[key] = strip_retired_provider(
                child, prose=(prose or key in _REPORT_COPY_FIELDS) and key not in _SOURCE_FIELDS
            )
        return stripped
    if isinstance(value, list):
        return [
            strip_retired_provider(child, prose=prose) for child in value
            if not is_retired_evidence(child, named=True)
            and not (prose and mentions_retired_provider(child))
        ]
    return value
