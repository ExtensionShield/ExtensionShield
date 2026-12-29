"""Which rule ran out of time on which file, from Semgrep's answers.

Semgrep has two time limits: one for a rule on a whole file, and one for following
values through one function (a fixpoint timeout). The two are kept apart. A file with a
timeout has a second try, which is counted here. This is a record: coverage, the gates
and the verdict do not read it.
"""

import os
import re
from collections import Counter
from typing import Dict, Iterator, List, Optional, Tuple

TIMEOUT = "timeout"
FIXPOINT = "fixpoint"
MAX_EXAMPLES = 20

# How Semgrep 1.182 names the rule of a fixpoint timeout, at the end of its message.
_FIXPOINT_RULE = re.compile(r"\[rules: \d+, first: ([^\]]+)\]$")


def fixpoint(payload: Dict, given: Dict[str, str]) -> Iterator[Tuple[str, str, str]]:
    """(limit, file, rule) for each fixpoint timeout in one answer of Semgrep.

    Semgrep lists these with its timing data, not with its errors, and names one rule
    in each. ``given`` maps every path Semgrep was given to the file it stands for.
    """
    timing = payload.get("time")
    entries = timing.get("fixpoint_timeouts") if isinstance(timing, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        location = entry.get("location") if isinstance(entry, dict) else None
        path = location.get("path") if isinstance(location, dict) else None
        file = given.get(os.path.abspath(path)) if isinstance(path, str) else None
        named = _FIXPOINT_RULE.search(str(entry.get("message"))) if file else None
        if named:
            yield FIXPOINT, file, named[1]


def record(found: List[Tuple[str, str, str]], second_try: Optional[List[Dict[str, int]]] = None) -> Dict:
    """The (limit, file, rule) of one run, with the fixpoint timeouts in a part of their own.

    The two limits are those of the first try. ``second_try`` counts the files that had
    one, and those it read to the end; a run without one has no such part.
    """
    counted = {**_counted(found, TIMEOUT), FIXPOINT: _counted(found, FIXPOINT)}
    return {**counted, "second_try": second_try[0]} if second_try else counted


def _counted(found: List[Tuple[str, str, str]], limit: str) -> Dict:
    """What ran into one limit: every rule counted once per file, a few files named."""
    pairs = {(file, rule) for its, file, rule in found if its == limit}
    files: Dict[str, List[str]] = {}
    for file, rule in sorted(pairs):
        files.setdefault(file, []).append(rule)
    return {
        "timeouts": len(pairs),
        "files": len(files),
        "by_rule": dict(sorted(Counter(rule for _, rule in pairs).items())),
        "examples": [{"file": f, "rules": files[f]} for f in list(files)[:MAX_EXAMPLES]],
    }
