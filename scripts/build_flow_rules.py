"""Write the reads and sends of docs/rules/reads_and_sends.yaml into the data-flow rule files.

Each rule names what it reads and where it sees that sent. Its lists of patterns come
from the table, so two rules that share a read or a send always share its patterns.
A read can name the words that a script must hold to be given to a rule. A rule with such
a read gets, under ``scripts`` in its metadata, those words and the names that the
patterns of each of its reads need (core/analyzers/trial_run.py reads them). Everything
else in a rule file is written there by hand. There are three rule files: the rules that
count, the rule for the value of a password field, which counts too and has a file of its
own, and the rules on trial.

Usage:
    uv run python scripts/build_flow_rules.py
"""

import itertools
import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "docs" / "rules" / "reads_and_sends.yaml"
RULE_FILE = ROOT / "src" / "extension_shield" / "config" / "flow_semgrep_rules.yaml"
PASSWORD_RULE_FILE = RULE_FILE.with_name("password_flow_semgrep_rules.yaml")
TRIAL_RULE_FILE = RULE_FILE.with_name("trial_flow_semgrep_rules.yaml")
RULE_FILES = (RULE_FILE, PASSWORD_RULE_FILE, TRIAL_RULE_FILE)

_RULE = re.compile(r"^- id: (\S+)\n", re.MULTILINE)
# A list of patterns in a rule: its key, and every line under it.
_LIST = re.compile(r"^  pattern-(sources|propagators|sanitizers|sinks):\n(?:  [-# ].*\n)+", re.MULTILINE)
# The metadata of a rule, and in it the scripts that the rule needs.
_METADATA = re.compile(r"^  metadata:\n(?:    .*\n)+", re.MULTILINE)
_SCRIPTS = re.compile(r"^    scripts:\n(?:    - .*\n|      .*\n)+", re.MULTILINE)
# In a pattern: a text in quotes, a name that stands for any code, and a name.
_QUOTED = re.compile(r"'[^'\n]*'|\"[^\"\n]*\"|`[^`]*`")
_ANY_CODE = re.compile(r"\$(?:\.\.\.)?[A-Z_][A-Z_0-9]*(?![A-Za-z0-9_$])")
_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
# Words of the language, and the bare $, are in too many scripts to tell them apart.
_NOT_ASKED_FOR = frozenset(
    """$ async await break case catch class const continue debugger default delete do else
    export extends false finally for function if import in instanceof let new null of
    return static super switch this throw true try typeof undefined var void while with
    yield""".split()
)


def build(text: str, table: dict) -> str:
    """The rule file ``text``, with the lists of every rule as ``table`` has them."""
    starts = [rule.start() for rule in _RULE.finditer(text)]
    parts = [text[start:end] for start, end in zip([0, *starts], [*starts, len(text)])]
    return parts[0] + "".join(_with_lists(part, table) for part in parts[1:])


def kinds(asked: dict) -> list:
    """The kinds of send that a rule of the table follows."""
    sent_to = asked["sent_to"]
    return sent_to if isinstance(sent_to, list) else [sent_to]


def names(pattern) -> list:
    """The names that a script must hold for a pattern to match in it: sets of names, of
    which the script holds at least one in full. An empty set needs no name."""
    if isinstance(pattern, list):  # every entry must match
        found = [names(entry) for entry in pattern]
        return _shortest(frozenset().union(*sets) for sets in itertools.product(*found))
    found = []
    for key, value in pattern.items():
        if key in ("pattern", "pattern-inside"):
            text = _ANY_CODE.sub(" ", _QUOTED.sub(" ", value))
            found.append([frozenset(_NAME.findall(text)) - _NOT_ASKED_FOR])
        elif key == "patterns":
            found.append(names(value))
        elif key == "pattern-either":  # one entry must match
            found.append(_shortest(needed for entry in value for needed in names([entry])))
    return _shortest(frozenset().union(*sets) for sets in itertools.product(*found))


def _shortest(sets) -> list:
    """``sets`` without each set that holds all of another one, in a fixed order."""
    sets = set(sets)
    return sorted((one for one in sets if not any(other < one for other in sets)), key=sorted)


def scripts(asked: dict, table: dict) -> list:
    """What a rule says under ``scripts`` in its metadata: for each of its reads, the words
    of the read and the names that its patterns need. Empty when none of its reads has
    words."""
    reads = [table["reads"][name] for name in asked["reads"]]
    if not any("words" in read for read in reads):
        return []
    ways = []
    for read in reads:
        sources = yaml.safe_load(read["patterns"])
        needed = _shortest(one for source in sources for one in names([source]))
        way = {"words": read["words"]} if "words" in read else {}
        if all(needed):
            way["names"] = [sorted(one) for one in needed]
        ways.append(way)
    return ways


def _scripts_text(ways: list) -> str:
    lines = []
    for way in ways:
        entries = []
        if "words" in way:
            entries.append("words: '" + way["words"].replace("'", "''") + "'")
        if "names" in way:
            entries += ["names:", *("- " + json.dumps(one) for one in way["names"])]
        lines += ["    - " + entries[0], *("      " + entry for entry in entries[1:])]
    return "    scripts:\n" + "".join(line + "\n" for line in lines) if lines else ""


def _with_lists(rule: str, table: dict) -> str:
    asked = table["rules"][_RULE.match(rule)[1]]
    said = _scripts_text(scripts(asked, table))
    rule = _METADATA.sub(lambda found: _SCRIPTS.sub("", found[0]) + said, rule, count=1)
    lists = {
        "sources": [table["reads"][name] for name in asked["reads"]],
        "propagators": [table["passed_on"][name] for name in asked.get("passed_on", [])],
        "sanitizers": [table["not_followed"][name] for name in asked["not_followed"]],
        "sinks": [send for send in table["sends"].values() if send["to"] in kinds(asked)],
    }

    def written(found: re.Match) -> str:
        patterns = "".join(entry["patterns"] for entry in lists[found[1]])
        return found[0].split("\n", 1)[0] + "\n" + re.sub(r"(?m)^(?=.)", "  ", patterns)

    return _LIST.sub(written, rule)


def main() -> None:
    table = yaml.safe_load(TABLE.read_text(encoding="utf-8"))
    for rule_file in RULE_FILES:
        rule_file.write_text(build(rule_file.read_text(encoding="utf-8"), table), encoding="utf-8")


if __name__ == "__main__":
    main()
