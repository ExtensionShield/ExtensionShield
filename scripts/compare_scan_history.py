#!/usr/bin/env python3
"""List subjects whose current scan record disagrees with the `scan_results` row.

A mismatch is a different verdict or a missing `scan_results` row. Scores are not
compared: scan records stop storing one in phase 7.4.

Run during the comparison period, before any read moves to the pointer:

    python scripts/compare_scan_history.py [path/to/ExtensionShield.db]

Exit status is 1 when there is at least one mismatch. SQLite only; for Supabase
use the query at the end of docs/scoring/2026-12-scan-history.md.
"""

import json
import sys

from extension_shield.api.scan_history import SqliteScanHistory
from extension_shield.core.config import get_settings


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else get_settings().database_path
    mismatches = SqliteScanHistory(str(path)).pointer_mismatches()
    for row in mismatches:
        print(json.dumps(row))
    print(f"{len(mismatches)} mismatch(es)", file=sys.stderr)
    return 1 if mismatches else 0


if __name__ == "__main__":
    sys.exit(main())
