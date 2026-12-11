"""
Analysis coverage of a scan, read from the signal pack alone.

The decision table needs to know what the scan could not analyze (its coverage
gaps) and whether any code analysis ran. Both are facts of the signal pack, so
they are computed here without the scoring engine (migration plan §4.8 row 2).

Nothing here computes or reads a score. The weighted-score engine that once
capped its scores on the same facts was removed in phase 7.6, and with it the
"score capped at 80" wording of the missing-code gap.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

from extension_shield.governance.signal_pack import SignalPack


INSUFFICIENT_DATA_REASON = "Insufficient analysis coverage (no SAST or network signals)"
SAST_MISSING_REASON = "SAST coverage missing; code was not analyzed"
SAST_FAILED_REASON = (
    "SAST scan failed or was incomplete; cannot clear as safe without "
    "code-analysis coverage"
)


def partial_code_coverage_reason(sast) -> str:
    """Explain why static analysis cannot clear the package."""
    if sast.coverage_state is None:
        return (
            "SAST coverage was not recorded for this scan; a rescan is needed to "
            "confirm every code unit was analyzed"
        )
    if sast.coverage_outdated:
        return (
            "SAST coverage was recorded by an older code inventory; a rescan is "
            "needed to confirm every code unit was analyzed"
        )
    if sast.coverage_state == "no_code":
        return (
            "SAST found no code the package names; only text files that could "
            "run as scripts were scanned"
        )
    if sast.code_files:
        return (
            f"SAST coverage was partial: {sast.unanalyzed_files} of {sast.code_files} "
            "code units were not analyzed"
        )
    return "SAST coverage was partial: not every code unit was analyzed"


@dataclass(frozen=True)
class Coverage:
    """What the scan analyzed. At most one of the first three gaps applies."""

    insufficient_data: bool
    """Neither static analysis nor network analysis produced anything."""
    sast_missing: bool
    """Static analysis scanned exactly zero files and found nothing, but network analysis ran."""
    partial_reason: Optional[str]
    """Why static analysis did not cover every code unit, when neither gap above applies
    and it ran without error."""
    scan_failed: bool
    """Static analysis crashed or timed out (it may still have scanned files)."""

    @property
    def analyzed(self) -> bool:
        """False when no code analysis ran at all."""
        return not self.insufficient_data

    @property
    def gaps(self) -> Tuple[str, ...]:
        """The coverage gaps, in the order the engine has always listed them."""
        gaps = []
        if self.insufficient_data:
            gaps.append(INSUFFICIENT_DATA_REASON)
        elif self.sast_missing:
            gaps.append(SAST_MISSING_REASON)
        elif self.partial_reason:
            gaps.append(self.partial_reason)
        if self.scan_failed:
            gaps.append(SAST_FAILED_REASON)
        return tuple(gaps)


def evaluate_coverage(signal_pack: SignalPack) -> Coverage:
    """The coverage of one scan. Reads only the signal pack.

    The three gaps are tested in the engine's order and with its exact tests.
    "Missing" means exactly zero files scanned; a saved report with another
    non-positive count (such as -1) falls through to the partial-coverage gap,
    as it always has.
    """
    sast = signal_pack.sast
    sast_ran = sast.files_scanned > 0 or bool(sast.deduped_findings)
    insufficient_data = not sast_ran and not signal_pack.network.enabled
    sast_missing = (
        not insufficient_data and sast.files_scanned == 0 and not sast.deduped_findings
    )
    scan_failed = bool(getattr(sast, "scan_error", False))
    partial_reason = (
        partial_code_coverage_reason(sast)
        if not insufficient_data
        and not sast_missing
        and not sast.coverage_complete
        and not sast.scan_error
        else None
    )
    return Coverage(
        insufficient_data=insufficient_data,
        sast_missing=sast_missing,
        partial_reason=partial_reason,
        scan_failed=scan_failed,
    )
