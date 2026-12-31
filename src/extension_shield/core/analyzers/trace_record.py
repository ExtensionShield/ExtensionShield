"""How far the data-flow rules read each script of a package, and why not to the end.

It is worked out from Semgrep's answers. ``full``: no rule stopped before the end of the
script. ``part``: a rule did, or how far the rules came is not known. ``none``: no rule
read it, also not in a second try. A script that its second try read to the end counts as
full here. This is a record: coverage, the gates and the verdict do not read it.
"""

from collections import Counter
from typing import Dict, Iterable, List, Set, Tuple

from extension_shield.core.analyzers.rule_timeouts import FIXPOINT, TIMEOUT

FULL, PART, NONE = "full", "part", "none"

TOO_LARGE = "too_large"  # Over a size limit, so no rule got it.
NOT_RUN = "not_run"  # The rules are turned off or missing.
FAILED = "failed"  # The run ended with an error.
RULE_TIME = "rule_time"  # A rule ran out of time on the script.
FUNCTION_TIME = "function_time"  # A rule ran out of time in one function.
UNFINISHED = "unfinished"  # Semgrep did not finish the script for another reason.

# How Semgrep names the warning of a run that gave up on a script for its memory limit.
OUT_OF_MEMORY = "Out of memory"

MAX_EXAMPLES = 200

# How far one script was read, and why no further.
Read = Tuple[str, List[str]]


def left_out(names: Iterable[str], reason: str) -> Dict[str, Read]:
    """Scripts that no rule read, all for one reason."""
    return {name: (NONE, [reason]) for name in names}


def of_run(
    names: Iterable[str],
    found: Dict[str, List],
    timeouts: Iterable[Tuple[str, str, str]],
    unfinished: Iterable[str],
    failed: bool,
    second_tries: Dict[str, Dict],
    rules: Iterable[str],
) -> Dict[str, Read]:
    """How far one run of the ``rules`` read each script it was given.

    ``timeouts`` are the (limit, file, rule) of the first try. ``second_tries`` holds
    Semgrep's answer for each script whose second try ended. One that read its script to
    the end counts instead of the first. One in which every rule ran out of time again, or
    that ran out of memory, counts as no second try. A run that failed can say of no script
    that it was read in full.
    """
    limits: Dict[str, Set[Tuple[str, str]]] = {}
    for limit, name, rule in timeouts:
        limits.setdefault(name, set()).add((limit, rule))
    unfinished, rules = set(unfinished), set(rules)
    read = {}
    for name in names:
        hit, stopped, again = limits.get(name, set()), name in unfinished, second_tries.get(name)
        if again and not again["incomplete"]:
            hit, stopped = {(limit, rule) for limit, _, rule in again["timeouts"]}, False
        elif again:
            late_again = {rule for limit, _, rule in again["timeouts"] if limit == TIMEOUT}
            if late_again >= rules or OUT_OF_MEMORY in again["incomplete"].values():
                again = None
        late = {rule for limit, rule in hit if limit == TIMEOUT}
        why = [
            reason
            for reason, stands in (
                (FAILED, failed),
                (FUNCTION_TIME, any(limit == FIXPOINT for limit, _ in hit)),
                (RULE_TIME, bool(late)),
                (UNFINISHED, stopped and not late),
            )
            if stands
        ]
        nothing = name not in found if failed else bool(late) and late >= rules and not again
        read[name] = (NONE if nothing else PART) if why else FULL, why
    return read


def record(read: Dict[str, Read]) -> Dict:
    """The record of a package: how many scripts were read how far, how often each reason
    stands, and by name some of those that were not read in full."""
    levels = Counter(level for level, _ in read.values())
    rest = [(name, level, why) for name, (level, why) in sorted(read.items()) if level != FULL]
    return {
        **{level: levels[level] for level in (FULL, PART, NONE)},
        "why": dict(sorted(Counter(reason for _, _, why in rest for reason in why).items())),
        "examples": [
            {"file": name, "read": level, "why": why} for name, level, why in rest[:MAX_EXAMPLES]
        ],
    }
