"""Run a crafted extension through the governance step a real scan uses.

`scan()` takes a manifest and either finished analyzer output or a list of rule
ids that matched, and returns the outcome in the words of ADR 0008. No network,
no Semgrep and no model call.
"""

import copy
from types import SimpleNamespace

from extension_shield.governance.signal_pack import SignalPack
from extension_shield.scoring.gates import HardGates
from extension_shield.workflow.governance_nodes import governance_node
from tests.rules import code_map

STORE_URL = "https://chromewebstore.google.com/detail/tool/" + "a" * 32
MANIFEST = {"manifest_version": 3, "name": "Tool", "version": "1.0", **code_map.CONTENT_AND_BACKGROUND}
# A listing that was read and that links a privacy policy.
LISTING = {
    "title": "Tool",
    "description": "A tool.",
    "privacy_policy": "https://tool.example/privacy",
}
COVERAGE = {
    "inventory_version": 7, "state": "complete", "code_files": 2, "analyzed_files": 2,
    "unanalyzed_files": 0, "unanalyzed_examples": [], "skipped_files": [], "inline_code": 0,
    "unresolved_references": 0, "absent_references": 0, "pattern_references": 0,
    "remote_references": 0, "unreadable_files": 0, "archive_anomalies": 0, "nested_archives": 0,
}


def raw_finding(rule_id, path="content.js", at=100, line="requires login", prefix=""):
    """One finding as Semgrep reports it when it is not signed in, unless given its line."""
    rule = code_map.code_rules().get(rule_id, {})
    return {
        "check_id": prefix + rule_id,
        "path": path,
        "start": {"line": 3, "col": 1, "offset": at},
        "end": {"line": 3, "col": 20, "offset": at + 20},
        "extra": {
            "severity": rule.get("severity", "WARNING"),
            "message": " ".join(rule.get("message", rule_id).split()),
            "metadata": rule.get("metadata") or {},
            "lines": line,
        },
    }


def analyzer_output(findings=(), flows=(), files=2):
    """The JavaScript analyzer's result for a package whose files were all checked."""
    names = ["content.js", "background.js"][:files]
    found = {name: [] for name in names}
    for item in findings:
        found[item["path"]].append(item)
    traced = {}
    for item in flows:
        traced.setdefault(item["path"], []).append(item)
    return {
        "sast_findings": found,
        "scan_error": False,
        "coverage": {**COVERAGE, "code_files": files, "analyzed_files": files},
        "flow_findings": traced,
        "flow_coverage": {"ran": True, "files": files, "incomplete": [], "too_large": [], "error": None},
    }


def scan(manifest=None, javascript=None, listing=LISTING, package_notes=None, **analysis):
    """The outcome of one crafted scan. `listing=None` is an uploaded package."""
    manifest = {**MANIFEST, **(manifest or {})}
    bundle = governance_node({
        "workflow_id": "rules",
        "chrome_extension_path": STORE_URL if listing is not None else "/tmp/tool.zip",
        "manifest_data": copy.deepcopy(manifest),
        "package_notes": copy.deepcopy(package_notes),
        "analysis_results": {"javascript_analysis": javascript or analyzer_output(), **analysis},
        "extension_metadata": dict(listing or {}),
        "extracted_files": ["manifest.json", "content.js", "background.js"],
        "extension_dir": None,
    }).update["governance_bundle"]
    decision = bundle["decision"]
    gates = HardGates().evaluate_all(SignalPack.model_validate(bundle["signal_pack"]), manifest)
    levels = {a["dimension"]: code_map.RESULT[a["level"]] for a in decision["assessments"]}
    return SimpleNamespace(
        verdict=decision["final_verdict"],
        row=decision["deciding_row"],
        areas=levels,
        signals={s["type"] for s in bundle["signals"]["signals"]},
        matched={
            r["rule_id"] for r in bundle["rule_results"]["rule_results"] if r["verdict"] != "ALLOW"
        },
        conditions={
            f"{gate.gate_id}.{code}" for gate in gates for code, ids in gate.conditions.items() if ids
        },
        deciding={d.rsplit("#", 1)[0] for a in decision["assessments"] for d in a["deciding"]},
        bundle=bundle,
    )
