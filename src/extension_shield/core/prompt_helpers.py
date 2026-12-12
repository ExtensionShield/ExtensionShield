"""Small helpers shared by the analyzers that build model prompts."""

from __future__ import annotations

import json
from typing import Any, Dict, List

_URL_INDICATORS = ("://", "*://", "http://", "https://", "file://", "ftp://", "<all_urls>")


def json_block(value: Any) -> str:
    """Serialize a value to a stable JSON block for a prompt."""
    try:
        return json.dumps(value or {}, indent=2, sort_keys=True, ensure_ascii=True)
    except (TypeError, ValueError):
        return json.dumps(str(value), ensure_ascii=True)


def is_url_pattern(permission: Any) -> bool:
    """Whether a manifest permission is a URL pattern rather than an API permission."""
    return isinstance(permission, str) and any(i in permission for i in _URL_INDICATORS)


def extract_host_permissions(manifest: Dict[str, Any]) -> List[str]:
    """Host permissions (MV3 ``host_permissions``, else URL patterns in MV2 ``permissions``)."""
    host_permissions = manifest.get("host_permissions", []) or []
    if not host_permissions:
        permissions = manifest.get("permissions", []) or []
        host_permissions = [p for p in permissions if is_url_pattern(p)]
    return [p for p in host_permissions if isinstance(p, str)]
