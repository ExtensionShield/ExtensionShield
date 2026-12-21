"""Summarise a worker attestation for CI, and decide whether the job fails.

    python3 tools/worker_attestation.py ATTESTATION.json SELFTEST_EXIT_STATUS

The self-test exits 0 for a valid attestation, 1 for an invalid one and 2 when
it could not run. The job fails when the self-test could not run, when the
attestation cannot be read, or when any check failed, was inconclusive or was
unsupported. One unsupported check is expected and does not fail the job:
metadata_outside, which no released kernel lets an unprivileged worker refuse.
Any other means the runtime lacks a mechanism, so isolation was not tested.
Writes a summary to $GITHUB_STEP_SUMMARY when set.
"""

from __future__ import annotations

import json
import os
import sys

# Unsupported on every runtime until ADR 0007 §12.3 is amended.
EXPECTED_UNSUPPORTED = frozenset({"metadata_outside"})


def summarise(attestation: dict) -> tuple[list[str], bool]:
    """(summary lines, whether the job fails)."""
    checks = attestation.get("checks") or []
    blocking = [entry for entry in checks if entry.get("status") in ("failed", "inconclusive")]
    unsupported = [entry for entry in checks if entry.get("status") == "unsupported"]
    unexpected = [entry for entry in unsupported if entry.get("id") not in EXPECTED_UNSUPPORTED]
    runtime = attestation.get("runtime") or {}
    lines = [
        f"### Worker attestation: {'valid' if attestation.get('valid') else 'INVALID'}",
        "",
        f"- profile: `{attestation.get('profile_id', '?')}`",
        f"- runtime: {runtime.get('system')} {runtime.get('kernel_release')} {runtime.get('machine')}, "
        f"Landlock ABI {runtime.get('landlock_abi')}, Yama scope {runtime.get('yama_ptrace_scope')}",
        f"- checks: {attestation.get('summary')}",
    ]
    overhead = (attestation.get("measurements") or {}).get("launch_overhead")
    if overhead:
        lines.append(
            f"- launcher overhead: {overhead.get('overhead_ms')} ms (median of {overhead.get('rounds')})"
        )
    for title, entries in (("Failed or inconclusive", blocking), ("Unsupported here", unsupported)):
        if entries:
            lines.extend(["", f"**{title}**", ""])
            lines.extend(
                f"- `{entry.get('id')}` ({entry.get('property')}): {entry.get('reason', '')}"
                for entry in entries
            )
    return lines, bool(blocking or unexpected) or not checks


def main(argv: list[str]) -> int:
    path, status = argv[1], argv[2] if len(argv) > 2 else ""
    if status not in ("0", "1"):
        print(f"the self-test could not run (exit status {status or 'unknown'})")
        return 1
    try:
        with open(path, encoding="utf-8") as handle:
            attestation = json.load(handle)
    except (OSError, ValueError) as error:
        print(f"no readable attestation: {type(error).__name__}")
        return 1
    lines, fails = summarise(attestation)
    text = "\n".join(lines) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(text)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
