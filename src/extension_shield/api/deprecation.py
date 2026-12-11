"""Deprecation headers for the numeric score fields.

The notice is docs/scoring/api-score-fields-migration.md. Responses from the
endpoints it lists carry ``Deprecation`` (RFC 9745), ``Sunset`` (RFC 8594) and a
``Link`` to the notice. The headers describe fields in the body; the body itself
is unchanged.
"""

from datetime import datetime, timezone
from email.utils import format_datetime
from typing import Dict

PUBLISHED = datetime(2026, 12, 10, tzinfo=timezone.utc)
REMOVAL = datetime(2026, 12, 12, tzinfo=timezone.utc)
NOTICE_URL = (
    "https://github.com/ExtensionShield/ExtensionShield/blob/master/"
    "docs/scoring/api-score-fields-migration.md"
)

_PREFIXES = (
    "/api/scan/results/",
    "/api/scan/enforcement_bundle/",
    "/api/scan/report/",
)
_PATHS = {
    "/api/scan/batch-results",
    "/api/statistics",
    "/api/recent",
    "/api/recent/",
    "/api/history",
    "/api/history/private",
}

HEADERS: Dict[str, str] = {
    "Deprecation": f"@{int(PUBLISHED.timestamp())}",
    "Sunset": format_datetime(REMOVAL, usegmt=True),
    "Link": f'<{NOTICE_URL}>; rel="deprecation"; type="text/html"',
}


def is_affected(path: str) -> bool:
    """Whether a request path is one of the endpoints the notice lists."""
    return path in _PATHS or path.startswith(_PREFIXES)


def deprecation_headers(path: str) -> Dict[str, str]:
    """The headers to add for ``path``; empty for every other endpoint."""
    return dict(HEADERS) if is_affected(path) else {}
