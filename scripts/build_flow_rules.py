"""Write the reads and sends of docs/rules/reads_and_sends.yaml into the data-flow rule file.

Each rule names what it reads and where it sees that sent. Its lists of patterns come
from the table, so two rules that share a read or a send always share its patterns.
Everything else in the rule file is written there by hand.

Usage:
    uv run python scripts/build_flow_rules.py
"""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "docs" / "rules" / "reads_and_sends.yaml"
RULE_FILE = ROOT / "src" / "extension_shield" / "config" / "flow_semgrep_rules.yaml"

_RULE = re.compile(r"^- id: (\S+)\n", re.MULTILINE)
# A list of patterns in a rule: its key, and every line under it.
_LIST = re.compile(r"^  pattern-(sources|sanitizers|sinks):\n(?:  [-# ].*\n)+", re.MULTILINE)


def build(text: str, table: dict) -> str:
    """The rule file ``text``, with the lists of every rule as ``table`` has them."""
    starts = [rule.start() for rule in _RULE.finditer(text)]
    parts = [text[start:end] for start, end in zip([0, *starts], [*starts, len(text)])]
    return parts[0] + "".join(_with_lists(part, table) for part in parts[1:])


def _with_lists(rule: str, table: dict) -> str:
    asked = table["rules"][_RULE.match(rule)[1]]
    lists = {
        "sources": [table["reads"][name] for name in asked["reads"]],
        "sanitizers": [table["not_followed"][name] for name in asked["not_followed"]],
        "sinks": [send for send in table["sends"].values() if send["to"] == asked["sent_to"]],
    }

    def written(found: re.Match) -> str:
        patterns = "".join(entry["patterns"] for entry in lists[found[1]])
        return found[0].split("\n", 1)[0] + "\n" + re.sub(r"(?m)^(?=.)", "  ", patterns)

    return _LIST.sub(written, rule)


def main() -> None:
    table = yaml.safe_load(TABLE.read_text(encoding="utf-8"))
    RULE_FILE.write_text(build(RULE_FILE.read_text(encoding="utf-8"), table), encoding="utf-8")


if __name__ == "__main__":
    main()
