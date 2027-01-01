"""Data-flow rules on trial: a rule file and a Semgrep run of their own.

A rule on trial is recorded and not judged (ADR 0008, §2.10). What it matches becomes a
note, as core/package_notes.py makes them: the rule, how often it matched and the first
places. The notes are kept with the scan and left out of served reports. No rule, gate or
verdict reads them.

The run starts after the data-flow rules that count have ended, with their second tries,
and gets no second try of its own. Whatever happens in it stays in its own record, under
``on_trial`` in the coverage of the data-flow rules. sast_config.json turns the run on
with trial_flow_rules_enabled. It is off unless that is set to true.

A rule can say which scripts it needs, under ``scripts`` in its metadata: words and
names that a script must hold to be given to the rule. Such a rule gets a Semgrep call of
its own, over the scripts that hold them. The other rules of the file get every script in
one call, as does a rule that says it in a way that cannot be read. When no rule says it,
the run is one call with the rule file itself.

The data-flow rule for the value of a password field, which counts, says in the same way
which scripts it needs (core/analyzers/password_run.py).
"""

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

import yaml

from extension_shield.core.package_notes import MAX_EXAMPLES
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

RULES_PATH = Path(__file__).parent.parent.parent / "config" / "trial_flow_semgrep_rules.yaml"
# Every id of a data-flow rule on trial starts with this.
RULE_PREFIX = "trial."
SWITCH = "trial_flow_rules_enabled"
# Where the record stands in the coverage of the data-flow rules.
KEY = "on_trial"
# At most this many scripts are named as not finished.
MAX_FILES = 200
# Where a rule says which scripts it needs, under its metadata.
CHECK = "scripts"
_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
# A way to need a script: its words, or None, and its lists of names.
Way = Tuple[Optional["re.Pattern[bytes]"], Tuple[Tuple["re.Pattern[bytes]", ...], ...]]


class Part(NamedTuple):
    """One Semgrep call of the run: its rules and its scripts. ``rule_id`` names the rule
    that asked for these scripts, and is None for the rules that get every script."""

    rules: List[Dict[str, Any]]
    files: List[str]
    rule_id: Optional[str] = None


def enabled(settings: Any) -> bool:
    """Whether the settings turn the run on. Only the value true does."""
    scanning = settings.get("scanning") if isinstance(settings, dict) else None
    return isinstance(scanning, dict) and scanning.get(SWITCH) is True


def _whole(name: str) -> "re.Pattern[bytes]":
    """Finds ``name`` where it stands as a whole name: no letter, digit, _ or $ beside it."""
    found = re.escape(name.encode())
    # The name comes first, so that the search can jump from one place with it to the next.
    return re.compile(found + rb"(?![A-Za-z0-9_$])(?<![A-Za-z0-9_$]" + found + rb")")


def check(rule: Any) -> Optional[List[Way]]:
    """Which scripts ``rule`` needs, as it says under ``scripts`` in its metadata; None
    when it says nothing.

    It is a list of ways to need a script. A way has ``words``, a regular expression that
    is looked for with upper and lower case alike, or ``names``, lists of names of which
    a script holds one list in full, each as a whole name, or both. Anything else is a
    ValueError: a rule that cannot say which scripts it needs gets them all.
    """
    metadata = rule.get("metadata") if isinstance(rule, dict) else None
    said = metadata.get(CHECK) if isinstance(metadata, dict) else None
    if said is None:
        return None
    if not isinstance(said, list) or not said:
        raise ValueError("no list of ways")
    ways: List[Way] = []
    for way in said:
        if not isinstance(way, dict) or not way or set(way) - {"words", "names"}:
            raise ValueError("a way that has more or less than words and names")
        words, names = way.get("words"), way.get("names", [])
        if "words" in way and (not isinstance(words, str) or not words):
            raise ValueError("words that are no regular expression")
        if not isinstance(names, list) or ("names" in way and not names):
            raise ValueError("names that are no list")
        for group in names:
            if not isinstance(group, list) or not group:
                raise ValueError("a list of names that is empty")
            if not all(isinstance(name, str) and _NAME.fullmatch(name) for name in group):
                raise ValueError("a name that is no name")
        try:
            found = re.compile(words.encode(), re.IGNORECASE) if words else None
        except (re.error, RecursionError, OverflowError) as exc:
            raise ValueError("words that are no regular expression") from exc
        ways.append((found, tuple(tuple(_whole(name) for name in group) for group in names)))
    return ways


def keeps(ways: Sequence[Way], text: bytes) -> bool:
    """Whether a script with this text is one that a rule with these ways needs."""
    # The names first: they are quicker to look for than the words.
    return any(
        (not names or any(all(name.search(text) for name in group) for group in names))
        and (words is None or words.search(text) is not None)
        for words, names in ways
    )


def _text(path: str) -> Optional[bytes]:
    """The bytes of a script; None when it cannot be read, or holds a zero byte and so
    may be text in a form that is not searched here. Such a script goes to every rule."""
    try:
        text = Path(path).read_bytes()
    except OSError:
        return None
    return None if b"\0" in text else text


def _rules(config: str) -> List[Dict[str, Any]]:
    """The rules of a rule file; none when it cannot be read as one."""
    try:
        rules = yaml.safe_load(Path(config).read_text(encoding="utf-8"))["rules"]
    except Exception:  # whatever the file is, Semgrep gets it as it is and says so
        return []
    if not isinstance(rules, list) or not all(isinstance(rule, dict) for rule in rules):
        return []
    return rules


def parts(config: str, files: List[str]) -> Optional[List[Part]]:
    """The Semgrep calls that run the rule file ``config`` over ``files``; None when no
    rule says which scripts it needs, and the run is one call with the rule file itself.

    The rules that get every script come first, in one part. Each rule that says which
    scripts it needs is a part of its own, with the scripts that hold what it asks for.
    A script that cannot be read as text goes to every rule.
    """
    every: List[Dict[str, Any]] = []
    asking: List[Tuple[Dict[str, Any], List[Way]]] = []
    for rule in _rules(config):
        try:
            ways = check(rule)
        except ValueError as exc:
            logger.warning(
                "A rule on trial says which scripts it needs in a way that cannot be read: %s",
                describe(exc),
            )
            ways = None
        if ways is None or not isinstance(rule.get("id"), str):
            every.append(rule)
        else:
            asking.append((rule, ways))
    if not asking:
        return None
    given: List[List[str]] = [[] for _ in asking]
    for path in files:
        text = _text(path)
        for kept, (_, ways) in zip(given, asking):
            if text is None or keeps(ways, text):
                kept.append(path)
    found = [Part(every, list(files))] if every else []
    return found + [Part([rule], kept, rule["id"]) for kept, (rule, _) in zip(given, asking)]


def write(rules: List[Dict[str, Any]], path: Path) -> str:
    """Write a rule file with ``rules`` to ``path``; the path as Semgrep takes it."""
    # Parts of a rule file can be one list in two places. Written as they are, YAML would
    # mark the second as a copy of the first, which Semgrep does not read.
    plain = json.loads(json.dumps({"rules": rules}))
    text = yaml.safe_dump(plain, sort_keys=False, allow_unicode=True, width=1000)
    path.write_text(text, encoding="utf-8")
    return str(path)


def record(
    found: Dict[str, Any],
    known: frozenset,
    *,
    files: int,
    seconds: float,
    failed: bool,
    incomplete: List[str],
    asked: Optional[List[Part]] = None,
    check_seconds: float = 0.0,
) -> Dict[str, Any]:
    """What one run noted and how it ended, from the findings of each file.

    A note names a place by its file and line and holds nothing of the code. Only the
    rules of the rule file are counted, and only under an id on trial. ``incomplete``
    names the scripts that the run did not read to the end. ``asked`` are the parts of
    the run, when a rule says which scripts it needs: the record then says for each such
    rule how many scripts it got and how many it left out, and how long it took to tell
    them apart. A script that a rule left out was not read by that rule.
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
    written = {
        "failed": failed,
        "files": files,
        "incomplete_files": len(incomplete),
        "incomplete": sorted(incomplete)[:MAX_FILES],
        "seconds": round(seconds, 3),
        "notes": [noted[rule_id] for rule_id in sorted(noted)],
    }
    if asked is not None:
        written[CHECK] = {
            "seconds": round(check_seconds, 3),
            "rules": [
                {
                    "rule_id": part.rule_id,
                    "given": len(part.files),
                    "left_out": files - len(part.files),
                }
                for part in asked
                if part.rule_id is not None
            ],
        }
    return written


def notes(javascript: Any) -> List[Dict[str, Any]]:
    """The notes in the result of the JavaScript analyzer; none when the run was off."""
    coverage = javascript.get("flow_coverage") if isinstance(javascript, dict) else None
    on_trial = coverage.get(KEY) if isinstance(coverage, dict) else None
    found = on_trial.get("notes") if isinstance(on_trial, dict) else None
    return list(found) if isinstance(found, list) else []


def is_note(note: Any) -> bool:
    """Whether a note comes from a data-flow rule on trial."""
    return isinstance(note, dict) and str(note.get("rule_id", "")).startswith(RULE_PREFIX)
