"""Keep model provider errors out of served reports.

Reports scanned before the analyzer stopped storing them can hold a provider's
raw error after "Analysis unavailable: ", which may carry account or billing
details. Served reports show the fixed text instead; storage is not changed.
"""

from typing import Any

PREFIX = "Analysis unavailable: "
REPLACEMENT = "Analysis unavailable."


def _scrub_text(text: str) -> str:
    start = text.find(PREFIX)
    return text if start < 0 else text[:start] + REPLACEMENT


def scrub(value: Any) -> Any:
    """A copy of `value` without provider errors; `value` itself if it has none.

    Only the containers that change are copied: a route may return a cached
    report that later reads still use.
    """
    if isinstance(value, str):
        return _scrub_text(value) if PREFIX in value else value
    if isinstance(value, dict):
        changed = None
        for key, child in value.items():
            clean = scrub(child)
            if clean is not child:
                if changed is None:
                    changed = dict(value)
                changed[key] = clean
        return value if changed is None else changed
    if isinstance(value, list):
        cleaned = [scrub(child) for child in value]
        if all(clean is child for clean, child in zip(cleaned, value)):
            return value
        return cleaned
    return value
