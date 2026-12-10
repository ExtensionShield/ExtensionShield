"""
Analysis coverage of a scan, read from the signal pack alone.

The decision table needs to know what the scan could not analyze (its coverage
gaps) and whether any code analysis ran. Both are facts of the signal pack, so
they are computed here without the scoring engine (migration plan §4.8 row 2).

The weighted-score engine reads the same facts to cap its scores. The caps stay
in the engine; nothing here computes or reads a score. worded_gaps keeps one
sentence of the engine's wording, so reports read exactly as before.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

from extension_shield.governance.signal_pack import SignalPack


INSUFFICIENT_DATA_REASON = "Insufficient analysis coverage (no SAST or network signals)"
SAST_MISSING_REASON = "SAST coverage missing; code was not analyzed"
# The engine's wording for the same gap when it also lowered the score to 80.
SAST_MISSING_CAPPED_REASON = "SAST coverage missing; score capped at 80"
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


def worded_gaps(coverage: Coverage, engine_reasons: Optional[Sequence[str]]) -> Tuple[str, ...]:
    """The gaps worded as reports have always worded them.

    Whether a gap exists never depends on a score. One wording does: when static
    analysis is missing and the engine also lowered the score to 80, its reason
    says so, and the decision table has always repeated that sentence. Until that
    wording is retired, this keeps it, so reports read exactly as before. It is
    the only place where the table's coverage still reads the engine.
    """
    if coverage.sast_missing and SAST_MISSING_CAPPED_REASON in (engine_reasons or ()):
        return tuple(
            SAST_MISSING_CAPPED_REASON if gap == SAST_MISSING_REASON else gap
            for gap in coverage.gaps
        )
    return coverage.gaps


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
