"""
Scoring enums kept after the weighted score was removed (phase 7.6).

The decision table decides every verdict (ADR 0006). What remains here is the
verdict enum and the risk-level enum that stored reports and the kept
`overall_risk` / `risk_level` fields use.
"""

from enum import Enum


class RiskLevel(str, Enum):
    """A risk level. Stored reports carry one; new scans take it from the verdict."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"

    @classmethod
    def from_score(cls, score: int) -> "RiskLevel":
        """
        The risk level of a stored score [0-100] (higher score = safer). Scores
        are no longer computed; older reports keep the ones they were saved with.

        Thresholds (aligned with frontend riskBands.js):
        - Red (HIGH/CRITICAL): 0-49
        - Yellow (MEDIUM/WARN): 50-74
        - Green (LOW/NONE): 75-100
        """
        if score < 50:
            # 0-49: Red zone (HIGH or CRITICAL)
            if score < 30:
                return cls.CRITICAL
            return cls.HIGH
        elif score < 75:
            # 50-74: Yellow zone (MEDIUM)
            return cls.MEDIUM
        else:
            # 75-100: Green zone (LOW or NONE)
            if score >= 95:
                return cls.NONE
            return cls.LOW


class Decision(str, Enum):
    """Governance decision for extension approval."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    NEEDS_REVIEW = "NEEDS_REVIEW"
