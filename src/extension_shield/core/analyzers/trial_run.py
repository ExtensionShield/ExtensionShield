"""Data-flow rules on trial: a rule file and a Semgrep run of their own.

A rule on trial is recorded and not judged (ADR 0008, §2.10). What it matches becomes a
note, as core/package_notes.py makes them: the rule, how often it matched and the first
places. The notes are kept with the scan and left out of served reports. No rule, gate or
verdict reads them.

The run starts after the data-flow rules that count have ended, with their second tries,
and gets no second try of its own. Whatever happens in it stays in its own record, under
``on_trial`` in the coverage of the data-flow rules. sast_config.json turns the run on
with trial_flow_rules_enabled. It is off unless that is set to true.
"""

from pathlib import Path
from typing import Any, Dict, List

from extension_shield.core.package_notes import MAX_EXAMPLES

RULES_PATH = Path(__file__).parent.parent.parent / "config" / "trial_flow_semgrep_rules.yaml"
# Every id of a data-flow rule on trial starts with this.
RULE_PREFIX = "trial."
SWITCH = "trial_flow_rules_enabled"
# Where the record stands in the coverage of the data-flow rules.
KEY = "on_trial"
# At most this many scripts are named as not finished.
MAX_FILES = 200


def enabled(settings: Any) -> bool:
    """Whether the settings turn the run on. Only the value true does."""
    scanning = settings.get("scanning") if isinstance(settings, dict) else None
    return isinstance(scanning, dict) and scanning.get(SWITCH) is True


def record(
    found: Dict[str, Any],
    known: frozenset,
    *,
    files: int,
    seconds: float,
    failed: bool,
    incomplete: List[str],
) -> Dict[str, Any]:
    """What one run noted and how it ended, from the findings of each file.

    A note names a place by its file and line and holds nothing of the code. Only the
    rules of the rule file are counted, and only under an id on trial. ``incomplete``
    names the scripts that the run did not read to the end.
    """
    noted: Dict[str, Dict[str, Any]] = {}
    for rel, findings in sorted(found.items()):
        for finding in findings if isinstance(findings, list) else []:
            rule_id = finding.get("check_id") if isinstance(finding, dict) else None
            if rule_id not in known or not rule_id.startswith(RULE_PREFIX):
                continue
            note = noted.setdefault(rule_id, {"rule_id": rule_id, "count": 0, "examples": []})
            note["count"] += 1
            if len(note["examples"]) < MAX_EXAMPLES:
                line = (finding.get("start") or {}).get("line")
                note["examples"].append({"file": rel, "line": line})
    return {
        "failed": failed,
        "files": files,
        "incomplete_files": len(incomplete),
        "incomplete": sorted(incomplete)[:MAX_FILES],
        "seconds": round(seconds, 3),
        "notes": [noted[rule_id] for rule_id in sorted(noted)],
    }


def notes(javascript: Any) -> List[Dict[str, Any]]:
    """The notes in the result of the JavaScript analyzer; none when the run was off."""
    coverage = javascript.get("flow_coverage") if isinstance(javascript, dict) else None
    on_trial = coverage.get(KEY) if isinstance(coverage, dict) else None
    found = on_trial.get("notes") if isinstance(on_trial, dict) else None
    return list(found) if isinstance(found, list) else []


def is_note(note: Any) -> bool:
    """Whether a note comes from a data-flow rule on trial."""
    return isinstance(note, dict) and str(note.get("rule_id", "")).startswith(RULE_PREFIX)
