"""Write the decision table's policy document to its data file.

    uv run python scripts/scoring/export_policy.py

The file is what a program that shares no code with the scanner reads. A test
proves it hashes to the value the code computes, so run this after any change
to the policy document in scoring/decision_table.py.
"""

from extension_shield.governance.evidence_record import POLICY_FILE, policy_document


def main() -> None:
    """Write the data file where the record's pins look for it."""
    POLICY_FILE.parent.mkdir(parents=True, exist_ok=True)
    POLICY_FILE.write_text(policy_document(), encoding="utf-8")
    print(f"wrote {POLICY_FILE}")


if __name__ == "__main__":
    main()
