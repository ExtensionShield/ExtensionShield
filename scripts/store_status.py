"""Read, probe or curate an extension's Chrome Web Store availability.

Store status is availability metadata only. It never changes a verdict.

    python scripts/store_status.py get EXTENSION_ID
    python scripts/store_status.py probe EXTENSION_ID
    python scripts/store_status.py set EXTENSION_ID unavailable --reason "delisted"

A curated status wins over the probe. Uses the database the API is configured
for (DB_BACKEND, DATABASE_PATH).
"""

import argparse
import sys
from pprint import pprint


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("get", "probe"):
        sub.add_parser(name).add_argument("extension_id")
    setter = sub.add_parser("set")
    setter.add_argument("extension_id")
    setter.add_argument("status", choices=["available", "unavailable", "unknown"])
    setter.add_argument("--reason", default=None)
    args = parser.parse_args(argv)

    from extension_shield.core import store_liveness

    if args.command == "probe":
        pprint(store_liveness.probe_store_availability(args.extension_id))
        return 0

    from extension_shield.api.database import db

    if args.command == "get":
        row = db.get_store_status(args.extension_id)
        pprint(row if row else f"No store status recorded for {args.extension_id}")
        return 0

    if not store_liveness.set_curated_status(db, args.extension_id, args.status, args.reason):
        print(f"Failed to set store status for {args.extension_id}", file=sys.stderr)
        return 1
    print(f"{args.extension_id}: store_status={args.status} (curated)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
