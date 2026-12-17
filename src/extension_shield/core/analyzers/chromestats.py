"""chrome-stats.com's own risk assessment of a store extension.

The detail record's ``risk`` object lists impact reasons (what the extension
can do) and likelihood reasons (signs of bad intent), each with a severity.
They are turned into points, capped at 20, and a level. The version the
assessment describes is recorded next to the scanned version, because the two
can differ.
"""

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from extension_shield.core.analyzers import BaseAnalyzer
from extension_shield.core.chrome_stats import ChromeStatsClient

logger = logging.getLogger(__name__)

MAX_POINTS = 20

# Points for one reason, by severity, from the provider's own "risk" number.
_IMPACT_POINTS = {
    "Critical": lambda risk: min(10, risk // 2),
    "High": lambda risk: min(5, risk // 3),
    "Medium": lambda risk: min(3, risk // 5),
}
_LIKELIHOOD_POINTS = {
    "Critical": lambda risk: min(12, abs(risk) * 2),
    "High": lambda risk: min(8, abs(risk) * 2),
    "Medium": lambda risk: min(4, abs(risk)),
}
_REMOVED_FROM_STORE_POINTS = 15

# The provider's record holds no assessment (core/analyzer_runs.py reads this).
NO_RISK_EVIDENCE = "Chrome Stats response contains no risk evidence"


def _reason_points(reasons: List[Dict[str, Any]], table, indicators: List[str], removed_counts: bool) -> int:
    points = 0
    for reason in reasons:
        severity = reason.get("severity", "Low")
        indicators.append(f"[{severity}] {reason.get('description', '')}")
        risk = reason.get("risk", 0)
        if removed_counts and reason.get("reason", "") == "removed-from-store":
            points += _REMOVED_FROM_STORE_POINTS
        elif severity in table:
            points += table[severity](risk)
    return points


def score_provider_risk(risk: Dict[str, Any]) -> Dict[str, Any]:
    impact = risk.get("riskImpact", 0)
    likelihood = risk.get("riskLikelihood", 0)
    impact_reasons = risk.get("riskImpactReasons", [])
    likelihood_reasons = risk.get("riskLikelihoodReasons", [])

    indicators: List[str] = []
    points = _reason_points(impact_reasons, _IMPACT_POINTS, indicators, removed_counts=False)
    points += _reason_points(likelihood_reasons, _LIKELIHOOD_POINTS, indicators, removed_counts=True)

    if points >= 15 or likelihood >= 3:
        level = "critical"
    elif points >= 10 or likelihood >= 2:
        level = "high"
    elif points >= 5 or likelihood >= 1:
        level = "medium"
    else:
        level = "low"

    return {
        "has_api_risk_data": True,
        "risk_impact": impact,
        "risk_likelihood": likelihood,
        "impact_reasons_count": len(impact_reasons),
        "likelihood_reasons_count": len(likelihood_reasons),
        "risk_indicators": indicators,
        "risk_score": min(MAX_POINTS, points),
        "risk_level": level,
    }


def has_provider_risk(risk: Any) -> bool:
    """A risk object with an integer score or at least one reason."""
    if not isinstance(risk, dict):
        return False
    scored = any(type(risk.get(key)) is int for key in ("riskImpact", "riskLikelihood"))
    reasoned = any(
        isinstance(risk.get(key), list) and risk[key] for key in ("riskImpactReasons", "riskLikelihoodReasons")
    )
    return scored or reasoned


def overall_level(points: int, level: str) -> str:
    if points >= 20 or level == "critical":
        return "critical"
    if points >= 15:
        return "high"
    if points >= 8:
        return "medium"
    return "low"


def _version_text(value: Any) -> Optional[str]:
    """A version as a trimmed string, or None when there is none."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    text = str(value).strip()
    return text or None


class ChromeStatsAnalyzer(BaseAnalyzer):
    """Reports chrome-stats.com's risk assessment for the scanned extension."""

    def __init__(self):
        super().__init__(name="ChromeStatsAnalyzer")
        self.client = ChromeStatsClient()
        self.enabled = self.client.enabled

    def _fetch_details(self, extension_id: str) -> Optional[Dict[str, Any]]:
        return self.client.details(extension_id)

    def analyze(
        self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None
    ) -> Optional[Dict]:
        if not self.enabled:
            return {"enabled": False, "message": "Chrome Stats analysis disabled (API key not configured)"}
        if not metadata or "extension_id" not in metadata:
            logger.warning("No extension id; skipping chrome-stats.com")
            return {"enabled": False, "error": "Extension ID required for Chrome Stats analysis"}

        extension_id = metadata["extension_id"]
        record = self._fetch_details(extension_id)
        if not isinstance(record, dict) or not record:
            return {"enabled": False, "error": "Failed to fetch Chrome Stats data"}
        if not has_provider_risk(record.get("risk")):
            return {"enabled": False, "error": NO_RISK_EVIDENCE}

        assessment = score_provider_risk(record["risk"])
        points = assessment["risk_score"]
        provider_version = _version_text(record.get("version"))
        scanned_version = _version_text((manifest or {}).get("version"))
        as_of = record.get("asOfDate")
        return {
            "enabled": True,
            "extension_id": extension_id,
            "overall_risk_level": overall_level(points, assessment["risk_level"]),
            "total_risk_score": points,
            "risk_indicators": list(assessment["risk_indicators"]),
            "api_risk_analysis": assessment,
            "provider_version": provider_version,
            "scanned_version": scanned_version,
            "version_match": (
                provider_version == scanned_version if provider_version and scanned_version else None
            ),
            "as_of_date": as_of if isinstance(as_of, str) else None,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }
