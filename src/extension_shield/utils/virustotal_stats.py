"""Translate live and persisted VirusTotal counts into completed outcomes."""

from collections.abc import Mapping

COMPLETED_OUTCOMES = ("malicious", "suspicious", "undetected", "harmless")


def completed_detection_stats(raw: object) -> dict[str, int]:
    """Count completed outcomes from an SDK mapping or a saved JSON object."""
    stats = raw if isinstance(raw, Mapping) else {}
    counts = {}
    for category in COMPLETED_OUTCOMES:
        count = stats.get(category)
        counts[category] = count if type(count) is int and count >= 0 else 0
    return {**counts, "total_engines": sum(counts.values())}
