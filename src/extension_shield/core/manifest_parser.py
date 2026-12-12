"""
Manifest Parser
"""

# Provenance: derived from ThreatXtension (https://github.com/barvhaim/ThreatXtension),
# MIT per its upstream README (no LICENSE file is published upstream).
# See docs/NOTICE for attribution.

import json
import re
from typing import Optional, Dict, Any, List
from pathlib import Path
import logging


logger = logging.getLogger(__name__)

# Chrome extension i18n placeholder: __MSG_<messageKey>__
_MSG_PATTERN = re.compile(r"__MSG_([A-Za-z0-9@_]+)__")


class ManifestParser:
    """
    Parse and extract data from Chrome extension manifest.json

    Supports both Manifest V2 and V3
    """

    def __init__(self, extension_dir):
        """Initialize the ManifestParser."""
        self.extension_dir = extension_dir

    def _extract_permissions(self, manifest: dict) -> List[str]:
        """
        Extract permissions list

        In Manifest V3, some permissions moved to host_permissions
        """
        permissions = manifest.get("permissions", [])

        # Manifest V2 sometimes includes host permissions in permissions array
        # Filter out URL patterns (they should be in host_permissions)
        if manifest.get("manifest_version") == 3:
            permissions = [p for p in permissions if not self._is_url_pattern(p)]

        return permissions

    def _extract_host_permissions(self, manifest: dict) -> List[str]:
        """
        Extract host permissions (URL patterns)

        Manifest V2: URLs in permissions array
        Manifest V3: Separate host_permissions array
        """
        if manifest.get("manifest_version") == 3:
            return manifest.get("host_permissions", [])
        # V2: Extract URL patterns from permissions
        permissions = manifest.get("permissions", [])
        return [p for p in permissions if self._is_url_pattern(p)]

    @staticmethod
    def _is_url_pattern(permission: str) -> bool:
        """Check if permission is a URL pattern"""
        url_indicators = ["://", "*://", "http://", "https://", "file://", "ftp://"]
        return any(indicator in permission for indicator in url_indicators)

    @staticmethod
    def _extract_content_scripts(manifest: dict) -> List[Dict]:
        """
        Extract content scripts with their configurations

        Returns list of:
        {
            'matches': ['*://example.com/*'],
            'js': ['content.js'],
            'css': ['style.css'],
            'run_at': 'document_idle',
            'all_frames': False
        }
        """
        content_scripts = manifest.get("content_scripts", [])

        structured = []
        for script in content_scripts:
            structured.append(
                {
                    "matches": script.get("matches", []),
                    "exclude_matches": script.get("exclude_matches", []),
                    "js": script.get("js", []),
                    "css": script.get("css", []),
                    "run_at": script.get("run_at", "document_idle"),
                    "all_frames": script.get("all_frames", False),
                    "match_about_blank": script.get("match_about_blank", False),
                }
            )

        return structured

    @staticmethod
    def _extract_background(manifest: dict) -> Optional[Dict]:
        """
        Extract background script/service worker

        Manifest V2: background.scripts or background.page
        Manifest V3: background.service_worker
        """
        background = manifest.get("background")

        if not background:
            return None

        if manifest.get("manifest_version") == 3:
            # V3: Service worker
            return {
                "type": "service_worker",
                "service_worker": background.get("service_worker"),
                "type_module": background.get("type") == "module",
            }
        # V2: Scripts or page
        return {
            "type": "scripts" if "scripts" in background else "page",
            "scripts": background.get("scripts", []),
            "page": background.get("page"),
            "persistent": background.get("persistent", True),
        }

    @staticmethod
    def _extract_web_accessible_resources(manifest: dict) -> List:
        """
        Extract web accessible resources

        V2: Array of strings
        V3: Array of objects with resources and matches
        """
        war = manifest.get("web_accessible_resources", [])

        if not war:
            return []

        # V3 format: array of objects
        if manifest.get("manifest_version") == 3 and war and isinstance(war[0], dict):
            return war
        # V2 format: array of strings
        return war

    @staticmethod
    def _extract_csp(manifest: dict) -> Optional[str]:
        """
        Extract Content Security Policy

        V2: String
        V3: Object with extension_pages and sandbox
        """
        csp = manifest.get("content_security_policy")

        if not csp:
            return None

        # V3: Object
        if isinstance(csp, dict):
            return csp.get("extension_pages", "")

        # V2: String
        return csp

    def _load_messages(self, raw_manifest: dict) -> Dict[str, str]:
        """Load _locales messages. Try default_locale, then 'en', then first available."""
        ext_path = Path(self.extension_dir)
        locales_dir = ext_path / "_locales"
        if not locales_dir.is_dir():
            return {}

        locales_to_try = []
        default = raw_manifest.get("default_locale")
        if default:
            locales_to_try.append(default)
        if "en" not in locales_to_try:
            locales_to_try.append("en")
        if default and default.startswith("en") and default != "en":
            locales_to_try.append("en_US")
            locales_to_try.append("en_GB")
        for d in sorted(locales_dir.iterdir()):
            if d.is_dir() and d.name not in locales_to_try:
                locales_to_try.append(d.name)

        for loc in locales_to_try:
            msg_path = locales_dir / loc / "messages.json"
            if msg_path.exists():
                try:
                    with open(msg_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    result = {}
                    for k, v in (data or {}).items():
                        if isinstance(v, dict) and "message" in v:
                            result[k] = str(v["message"])
                    return result
                except (json.JSONDecodeError, OSError) as e:
                    logger.debug("Could not load _locales/%s/messages.json: %s", loc, e)
        return {}

    def _resolve_msg_placeholder(self, text: str, messages: Dict[str, str]) -> str:
        """Replace __MSG_key__ with value from messages, or return original if not found."""
        if not text or not isinstance(text, str):
            return text
        match = _MSG_PATTERN.fullmatch(text.strip())
        if match:
            key = match.group(1)
            return messages.get(key, text)
        # Handle inline __MSG_xxx__ within longer strings (Chrome allows this)
        def repl(m):
            return messages.get(m.group(1), m.group(0))
        return _MSG_PATTERN.sub(repl, text)

    def parse(self) -> Optional[Dict[str, Any]]:
        """
        Parse manifest.json from extension directory

        Returns:
            dict: Parsed and structured manifest data

        Raises:
            FileNotFoundError: If manifest.json not found
            json.JSONDecodeError: If manifest.json is invalid
        """
        extension_path = Path(self.extension_dir)
        manifest_path = extension_path / "manifest.json"

        if not manifest_path.exists():
            # extension_dir is under EXTENSION_STORAGE_PATH (extracted_<name>_<pid> or a subdir)
            try:
                top = list(extension_path.iterdir())[:15] if extension_path.is_dir() else []
                top_str = ", ".join(str(p.name) for p in top)
            except Exception:
                top_str = "(unable to list)"
            raise FileNotFoundError(
                f"manifest.json not found in {self.extension_dir}. "
                f"Ensure the ZIP contains manifest.json at the root or in a single top-level folder. "
                f"Top-level contents: [{top_str}]"
            )

        logger.info("Parsing manifest from: %s", manifest_path)

        # Guard against malformed or malicious manifests that are unreasonably large.
        _MAX_MANIFEST_BYTES = 512 * 1024  # 512 KB
        manifest_size = manifest_path.stat().st_size
        if manifest_size > _MAX_MANIFEST_BYTES:
            raise ValueError(
                f"manifest.json is too large ({manifest_size} bytes). "
                f"Maximum allowed size is {_MAX_MANIFEST_BYTES} bytes."
            )

        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                raw_manifest = json.load(f)

            messages = self._load_messages(raw_manifest)
            raw_name = raw_manifest.get("name", "Unknown")
            raw_desc = raw_manifest.get("description", "")

            # Resolve __MSG_*__ placeholders for name and description
            name = self._resolve_msg_placeholder(raw_name, messages) if raw_name else "Unknown"
            description = self._resolve_msg_placeholder(raw_desc, messages) if raw_desc else ""

            # Extract and structure data
            parsed = {
                # Basic info (with i18n placeholders resolved)
                "name": name,
                "version": raw_manifest.get("version", "Unknown"),
                "manifest_version": raw_manifest.get("manifest_version", 2),
                "description": description,
                # Permissions (CRITICAL for risk scoring)
                "permissions": self._extract_permissions(raw_manifest),
                "host_permissions": self._extract_host_permissions(raw_manifest),
                "optional_permissions": raw_manifest.get("optional_permissions", []),
                # Scripts
                "content_scripts": self._extract_content_scripts(raw_manifest),
                "background": self._extract_background(raw_manifest),
                # UI Components
                "action": raw_manifest.get("action")
                or raw_manifest.get("browser_action")
                or raw_manifest.get("page_action"),
                "options_page": raw_manifest.get("options_page")
                or raw_manifest.get("options_ui", {}).get("page"),
                # Security-relevant fields
                "web_accessible_resources": self._extract_web_accessible_resources(raw_manifest),
                "externally_connectable": raw_manifest.get("externally_connectable"),
                "content_security_policy": self._extract_csp(raw_manifest),
                "update_url": raw_manifest.get("update_url"),
                # Additional
                "icons": raw_manifest.get("icons", {}),
                "homepage_url": raw_manifest.get("homepage_url"),
                "author": raw_manifest.get("author"),
            }

            logger.info("Manifest parsed successfully: %s v%s", parsed["name"], parsed["version"])
            logger.debug(
                "Permissions: %d, Content Scripts: %d",
                len(parsed["permissions"]),
                len(parsed["content_scripts"]),
            )

            return parsed

        except json.JSONDecodeError as e:
            logger.error("Invalid JSON in manifest.json: %s", e)
            raise
        except Exception as e:
            logger.error("Error parsing manifest: %s", e)
            raise
