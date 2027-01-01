"""The data-flow rule for the value of a password field: a rule file and a Semgrep call of
its own.

The rule counts. Its matches join the matches of the other data-flow rules, and the
PURPOSE_MISMATCH gate reads them there (docs/rules/register.yaml says what a match can
do).

The call starts after the data-flow rules of flow_semgrep_rules.yaml have ended, with
their second tries, and gets no second try of its own. The rule says which scripts it
needs, under ``scripts`` in its metadata (core/analyzers/trial_run.py reads that). The
call gets those scripts and the rule file itself. When no script is one of them, no call
starts. A script that the rule does not need counts as read by it.

What happened in the call stays in its own record, under ``password_run`` in the coverage
of the data-flow rules: a call that fails, or that does not finish a script, changes
nothing else in the result of the scan. The record is kept with the scan and left out of
served reports. A match is kept as a finding of the data-flow rules is, with the rule's
category and without its list of scripts.
"""

from pathlib import Path
from typing import Any, Dict, List

from extension_shield.core.analyzers import trial_run

RULES_PATH = Path(__file__).parent.parent.parent / "config" / "password_flow_semgrep_rules.yaml"
# Where the record stands in the coverage of the data-flow rules.
KEY = "password_run"


def given(config: str, files: List[str]) -> List[str]:
    """The scripts of ``files`` that the call gets: those that a rule of the rule file
    ``config`` needs, in the order of ``files``. Every script, when a rule does not say
    which scripts it needs or says it in a way that cannot be read."""
    asked = trial_run.parts(config, files)
    if asked is None:
        return list(files)
    needed = {path for part in asked for path in part.files}
    return [path for path in files if path in needed]


def finding(item: Dict[str, Any]) -> Dict[str, Any]:
    """A match as the scan keeps it. What the rule says about the scripts it needs is for
    the call and no part of a finding, so the finding's metadata is left without it."""
    extra = item.get("extra")
    metadata = extra.get("metadata") if isinstance(extra, dict) else None
    if not isinstance(metadata, dict) or trial_run.CHECK not in metadata:
        return item
    kept = {key: value for key, value in metadata.items() if key != trial_run.CHECK}
    return {**item, "extra": {**extra, "metadata": kept}}


def record(*, files: int, scripts: int, incomplete: List[str], failed: bool) -> Dict[str, Any]:
    """How one call ended. ``files`` are the scripts that the data-flow rules get,
    ``scripts`` those of them that the rule needed. ``incomplete`` names the scripts that
    the call did not read to the end."""
    return {
        "failed": failed,
        "files": files,
        "given": scripts,
        "left_out": files - scripts,
        "incomplete_files": len(incomplete),
        "incomplete": sorted(incomplete)[: trial_run.MAX_FILES],
    }


def joined(flows: Dict[str, List], more: Dict[str, List]) -> Dict[str, List]:
    """The matches of the data-flow rules with those of the call, by file."""
    if not more:
        return flows
    found = {rel: list(items) for rel, items in flows.items()}
    for rel, items in more.items():
        found.setdefault(rel, []).extend(items)
    return dict(sorted(found.items()))
