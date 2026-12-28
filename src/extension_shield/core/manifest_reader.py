"""Read an unpacked extension's manifest.json into the summary the scan uses.

The summary follows the Chrome manifest format (versions 2 and 3): see
https://developer.chrome.com/docs/extensions/reference/manifest. Version 3
lists host access under ``host_permissions``; version 2 mixes URL match
patterns into ``permissions``.
"""

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

MAX_MANIFEST_BYTES = 512 * 1024

# A string containing one of these is a URL match pattern, not an API permission.
# "<all_urls>" is deliberately absent: it stays where the manifest put it.
_MATCH_PATTERN_MARKERS = ("://", "*://", "http://", "https://", "file://", "ftp://")

# Chrome replaces __MSG_name__ with the message from _locales/<locale>/messages.json.
_PLACEHOLDER = re.compile(r"__MSG_([A-Za-z0-9@_]+)__")


def read_manifest(extension_dir: str) -> Dict[str, Any]:
    """Summarise ``extension_dir``/manifest.json.

    Raises FileNotFoundError when there is no manifest, ValueError when it is
    over MAX_MANIFEST_BYTES, and json.JSONDecodeError when it is not JSON.
    """
    root = Path(extension_dir)
    path = root / "manifest.json"
    if not path.exists():
        raise FileNotFoundError(
            f"manifest.json not found in {extension_dir}. The package needs "
            f"manifest.json at its root or inside one top-level folder. "
            f"Top-level contents: [{_first_entries(root)}]"
        )

    size = path.stat().st_size
    if size > MAX_MANIFEST_BYTES:
        raise ValueError(
            f"manifest.json is too large ({size} bytes); the limit is "
            f"{MAX_MANIFEST_BYTES} bytes."
        )

    logger.info("Reading the manifest")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
        summary = _summarise(raw, _locale_messages(root, raw))
    except json.JSONDecodeError as exc:
        logger.error("manifest.json is not valid JSON: %s", describe(exc))
        raise
    except Exception as exc:
        logger.error("Could not read manifest.json: %s", describe(exc))
        raise

    logger.info("Manifest read")
    return summary


def _first_entries(root: Path, limit: int = 15) -> str:
    try:
        entries = list(root.iterdir())[:limit] if root.is_dir() else []
    except Exception:
        return "(unable to list)"
    return ", ".join(entry.name for entry in entries)


def _summarise(raw: Dict[str, Any], messages: Dict[str, str]) -> Dict[str, Any]:
    version = raw.get("manifest_version", 2)
    is_v3 = raw.get("manifest_version") == 3
    declared = raw.get("permissions", [])
    name = raw.get("name", "Unknown")
    description = raw.get("description", "")

    if is_v3:
        api_permissions = [p for p in declared if not _is_match_pattern(p)]
        host_permissions = raw.get("host_permissions", [])
    else:
        api_permissions = declared
        host_permissions = [p for p in declared if _is_match_pattern(p)]

    return {
        "name": _localise(name, messages) if name else "Unknown",
        "version": raw.get("version", "Unknown"),
        "manifest_version": version,
        "description": _localise(description, messages) if description else "",
        "permissions": api_permissions,
        "host_permissions": host_permissions,
        "optional_permissions": raw.get("optional_permissions", []),
        "optional_host_permissions": raw.get("optional_host_permissions") or [],
        "content_scripts": [_content_script(entry) for entry in raw.get("content_scripts", [])],
        "background": _background(raw.get("background"), is_v3),
        "action": raw.get("action") or raw.get("browser_action") or raw.get("page_action"),
        "options_page": raw.get("options_page") or raw.get("options_ui", {}).get("page"),
        "web_accessible_resources": raw.get("web_accessible_resources", []) or [],
        "externally_connectable": raw.get("externally_connectable"),
        "content_security_policy": _extension_pages_csp(raw.get("content_security_policy")),
        "declarative_net_request": raw.get("declarative_net_request"),
        "chrome_settings_overrides": _settings_overrides(
            raw.get("chrome_settings_overrides"), messages
        ),
        "chrome_url_overrides": raw.get("chrome_url_overrides"),
        "sandbox": raw.get("sandbox"),
        "update_url": raw.get("update_url"),
        "icons": raw.get("icons", {}),
        "homepage_url": raw.get("homepage_url"),
        "author": raw.get("author"),
    }


def _is_match_pattern(permission: str) -> bool:
    return any(marker in permission for marker in _MATCH_PATTERN_MARKERS)


def _content_script(entry: Dict[str, Any]) -> Dict[str, Any]:
    """One content_scripts entry, with Chrome's defaults filled in."""
    defaults = {
        "matches": [],
        "exclude_matches": [],
        "js": [],
        "css": [],
        "run_at": "document_idle",
        "all_frames": False,
        "match_about_blank": False,
    }
    return {key: entry.get(key, default) for key, default in defaults.items()}


def _background(background: Any, is_v3: bool) -> Optional[Dict[str, Any]]:
    """Version 3 runs a service worker; version 2 runs scripts or a page."""
    if not background:
        return None
    if is_v3:
        return {
            "type": "service_worker",
            "service_worker": background.get("service_worker"),
            "type_module": background.get("type") == "module",
        }
    return {
        "type": "scripts" if "scripts" in background else "page",
        "scripts": background.get("scripts", []),
        "page": background.get("page"),
        "persistent": background.get("persistent", True),
    }


def _extension_pages_csp(policy: Any) -> Optional[str]:
    """Version 2 gives the policy as a string; version 3 as {"extension_pages": ...}."""
    if not policy:
        return None
    if isinstance(policy, dict):
        return policy.get("extension_pages", "")
    return policy


def _settings_overrides(overrides: Any, messages: Dict[str, str]) -> Any:
    """The search, homepage and start page an extension sets. Any value may hold a placeholder:
    https://developer.chrome.com/docs/extensions/reference/manifest/chrome-settings-override
    """

    def filled(value: Any) -> Any:
        if isinstance(value, list):
            return [_localise(item, messages) for item in value]
        return _localise(value, messages)

    if not isinstance(overrides, dict):
        return overrides
    settings = {key: filled(value) for key, value in overrides.items()}
    provider = overrides.get("search_provider")
    if isinstance(provider, dict):
        settings["search_provider"] = {key: filled(value) for key, value in provider.items()}
    return settings


def _locale_messages(root: Path, raw: Dict[str, Any]) -> Dict[str, str]:
    """Messages from the first readable locale: the default locale, then English,
    then any other locale in name order."""
    locales = root / "_locales"
    if not locales.is_dir():
        return {}
    for locale in _locale_order(locales, raw.get("default_locale")):
        path = locales / locale / "messages.json"
        if not path.exists():
            continue
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (json.JSONDecodeError, OSError) as exc:
            logger.debug("Skipping a locale's messages.json: %s", describe(exc))
            continue
        if not data:
            return {}
        return {
            key: str(value["message"])
            for key, value in data.items()
            if isinstance(value, dict) and "message" in value
        }
    return {}


def _locale_order(locales: Path, default: Optional[str]) -> List[str]:
    order: List[str] = [default] if default else []
    if "en" not in order:
        order.append("en")
    if default and default.startswith("en") and default != "en":
        order += ["en_US", "en_GB"]
    order += sorted(d.name for d in locales.iterdir() if d.is_dir() and d.name not in order)
    return order


def _localise(text: Any, messages: Dict[str, str]) -> Any:
    """Replace __MSG_name__ placeholders; unknown names are left as written."""
    if not text or not isinstance(text, str):
        return text
    whole = _PLACEHOLDER.fullmatch(text.strip())
    if whole:
        return messages.get(whole.group(1), text)
    return _PLACEHOLDER.sub(lambda m: messages.get(m.group(1), m.group(0)), text)
