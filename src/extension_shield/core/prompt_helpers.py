"""Small helpers shared by the analyzers that build model prompts."""

from __future__ import annotations

import json
import re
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


def classify_host_access_scope(manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Host access scope of a manifest: NONE, SINGLE_DOMAIN, MULTI_DOMAIN or ALL_WEBSITES."""
    broad_patterns = [
        "<all_urls>",
        "*://*/*",
        "http://*/*",
        "https://*/*",
        "file:///*",
    ]

    host_permissions = extract_host_permissions(manifest)
    if not host_permissions:
        return {
            "host_scope_label": "NONE",
            "patterns_count": 0,
            "domains": [],
            "has_all_urls": False,
        }

    has_all_urls = "<all_urls>" in host_permissions
    has_broad = any(pattern in host_permissions for pattern in broad_patterns)
    if has_broad:
        return {
            "host_scope_label": "ALL_WEBSITES",
            "patterns_count": len(host_permissions),
            "domains": [],
            "has_all_urls": has_all_urls,
        }

    domains = set()
    for pattern in host_permissions:
        match = re.search(
            r"(?:https?://)?(?:\*\.)?([a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+)",
            pattern,
        )
        if match:
            domains.add(match.group(1).lower())

    top_domains = sorted(domains)[:10]
    if len(domains) == 1:
        return {
            "host_scope_label": "SINGLE_DOMAIN",
            "patterns_count": len(host_permissions),
            "domains": top_domains,
            "has_all_urls": has_all_urls,
        }
    return {
        "host_scope_label": "MULTI_DOMAIN",
        "patterns_count": len(host_permissions),
        "domains": top_domains,
        "has_all_urls": has_all_urls,
    }
