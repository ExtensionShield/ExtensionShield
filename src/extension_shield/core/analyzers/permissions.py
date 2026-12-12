"""Permission review: what the extension asks for, and whether it fits its purpose.

Three parts:
- each known API permission goes to the language model with the extension's
  name and description, which answers whether the permission is reasonable;
  a failed answer is "unavailable", never "reasonable";
- host permissions are checked for all-sites patterns and for sensitive
  domains (config/sensitive_domains.json);
- screenshot capture is detected from permissions and bundled libraries.
"""

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv
from langchain_core.output_parsers import JsonOutputParser
from langchain_core.prompts import PromptTemplate
from langchain_core.runnables import RunnableSequence

from extension_shield.core.analyzers import BaseAnalyzer
from extension_shield.llm.clients import get_chat_llm_client
from extension_shield.llm.prompts import get_prompts

load_dotenv()
logger = logging.getLogger(__name__)

_PACKAGE = Path(__file__).parent.parent.parent
PERMISSION_NOTES_PATH = _PACKAGE / "data" / "permission_notes.json"
SENSITIVE_DOMAINS_PATH = _PACKAGE / "config" / "sensitive_domains.json"

# Pause between model calls: some providers allow 2 requests a second.
_MODEL_CALL_GAP_SECONDS = 0.6
# What a report says when the model gave no answer for a permission.
UNAVAILABLE_TEXT = "Analysis unavailable."

ALL_SITES = {
    "<all_urls>": "Access to ALL websites and local files",
    "*://*/*": "Access to all HTTP/HTTPS websites",
    "http://*/*": "Access to all HTTP websites",
    "https://*/*": "Access to all HTTPS websites",
    "file:///*": "Access to local files on computer",
}
_HOST_IN_PATTERN = re.compile(r"(?:.*://)?(?:\*\.)?([a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+)")

_CAPTURE_PERMISSIONS = ("desktopCapture", "tabCapture")
_CAPTURE_LIBRARIES = ("html2canvas", "html2pdf")
_CAPTURE_FILES = (
    "html2canvas.js",
    "html2canvas.min.js",
    "html2pdf.js",
    "html2pdf.min.js",
    "html2pdf.bundle.js",
    "html2pdf.bundle.min.js",
)


def load_permission_notes() -> Dict[str, Dict[str, Any]]:
    with open(PERMISSION_NOTES_PATH, "r", encoding="utf-8") as handle:
        return json.load(handle)["permissions"]


def load_sensitive_domains() -> Dict[str, Any]:
    try:
        with open(SENSITIVE_DOMAINS_PATH, "r", encoding="utf-8") as handle:
            return json.load(handle).get("categories", {})
    except FileNotFoundError:
        logger.warning("No sensitive domain list at %s", SENSITIVE_DOMAINS_PATH)
    except json.JSONDecodeError as exc:
        logger.error("Sensitive domain list is not valid JSON: %s", exc)
    return {}


class PermissionsAnalyzer(BaseAnalyzer):
    """Reviews an extension's API permissions, host permissions and capture ability."""

    def __init__(self):
        super().__init__(name="PermissionsAnalyzer")
        self.permission_notes = load_permission_notes()
        self.sensitive_domains_config = load_sensitive_domains()

    def analyze(
        self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None
    ) -> Optional[Dict]:
        if manifest is None:
            return None
        logger.info("Reviewing permissions")
        summary, details = self._analyze_permissions(
            manifest.get("name", "Unknown Extension"),
            manifest.get("description", ""),
            manifest.get("permissions", []),
        )
        return {
            "permissions_analysis": summary,
            "permissions_details": details,
            "host_permissions_analysis": self._analyze_host_permissions(manifest.get("host_permissions", [])),
            "screenshot_capture_analysis": detect_screenshot_capture(manifest, extension_dir),
        }

    # --- API permissions ----------------------------------------------------------

    def _analyze_permissions(
        self, extension_name: str, extension_description: str, permissions: List
    ) -> Tuple[Optional[str], Optional[Dict]]:
        """Ask the model about each known permission, one call at a time."""
        known = [permission for permission in permissions if permission in self.permission_notes]
        if not known:
            logger.info("No known permissions to review")
            return None, None

        verdicts: Dict[str, Dict[str, Any]] = {}
        for index, permission in enumerate(known):
            try:
                chain = self._analyze_permission(
                    extension_name=extension_name,
                    extension_description=extension_description,
                    permission_name=permission,
                    permission_info=self.permission_notes[permission],
                )
                verdicts[permission] = chain.invoke({})
                if index < len(known) - 1:
                    time.sleep(_MODEL_CALL_GAP_SECONDS)
            except Exception as exc:
                logger.warning("No answer for permission %s: %s", permission, exc)
                # The provider's error stays in the log: reports are public, and
                # its text can carry account or billing details.
                verdicts[permission] = {
                    "is_reasonable": None,
                    "status": "unavailable",
                    "justification_reasoning": UNAVAILABLE_TEXT,
                }
        return describe_permission_review(permissions, verdicts), verdicts

    def _analyze_permission(
        self,
        extension_name: str,
        extension_description: str,
        permission_name: str,
        permission_info: Dict,
    ) -> RunnableSequence:
        template = get_prompts("permission_analysis").get("permission_analysis")
        if not template:
            raise NotImplementedError
        prompt = PromptTemplate(
            input_variables=[
                "extension_name",
                "extension_description",
                "permission_name",
                "permission_description",
                "permission_capabilities",
            ],
            template=template,
        ).partial(
            extension_name=extension_name,
            extension_description=extension_description,
            permission_name=permission_name,
            permission_description=permission_info.get("does", ""),
            permission_capabilities=", ".join(permission_info.get("grants", [])),
        )
        model = get_chat_llm_client(
            model_name=os.getenv("LLM_MODEL", "rits/openai/gpt-oss-20b"),
            model_parameters={"temperature": 0.05, "max_tokens": 1024},
        )
        return prompt | model | JsonOutputParser()

    # --- host permissions ---------------------------------------------------------

    def _analyze_host_permissions(self, host_permissions: List) -> Optional[str]:
        lines = [all_sites_line(host_permissions)]
        sensitive = self._detect_sensitive_domains(host_permissions)
        if sensitive:
            lines.append("\n📋 Sensitive domain access detected:")
            lines += [f"  - {category}: {', '.join(sorted(hosts))}" for category, hosts in sensitive.items()]
        return "\n".join(lines)

    def _detect_sensitive_domains(self, host_permissions: List) -> Dict[str, List[str]]:
        """Sensitive-domain category name → hosts of the permissions that reach it."""
        found: Dict[str, List[str]] = {}
        for permission in host_permissions:
            host = host_of(permission)
            if not host:
                continue
            for key, category in self.sensitive_domains_config.items():
                if not category.get("enabled", False):
                    continue
                if any(within(host, domain) for domain in category.get("domains", [])):
                    hosts = found.setdefault(category.get("name", key), [])
                    if host not in hosts:
                        hosts.append(host)
        return found


def describe_permission_review(permissions: List, verdicts: Dict[str, Dict[str, Any]]) -> str:
    """The plain-text summary shown in the report."""
    text = "The extension requests the following permissions:\n"
    text += "\n".join(f"- {permission}" for permission in permissions) + "\n"
    flagged = [p for p, verdict in verdicts.items() if verdict.get("is_reasonable") is False]
    unknown = [p for p, verdict in verdicts.items() if verdict.get("is_reasonable") is None]
    if flagged:
        text += "\n⚠️ Suspicious permissions detected:\n"
        for permission in flagged:
            reason = verdicts[permission].get("justification_reasoning", "No reason provided.")
            text += f"- {permission}: {reason}\n"
    elif not unknown:
        text += "\n✅ All permissions appear to be reasonable."
    if unknown:
        text += (
            "\nℹ️ Permission reasonableness could not be assessed for: "
            + ", ".join(unknown)
            + " (analysis unavailable)."
        )
    return text


def all_sites_line(host_permissions: List) -> str:
    """The first all-sites or heavily wildcarded pattern, or that there is none."""
    for pattern in host_permissions:
        if pattern in ALL_SITES:
            return f"⚠️ Critical host permission detected: {pattern} ({ALL_SITES[pattern]})"
        if pattern.count("*") > 2:
            return f"⚠️ Potentially critical host permission detected: {pattern} (excessive wildcards)"
    return "✅ No critical host permissions detected."


def host_of(pattern: str) -> Optional[str]:
    """The host a match pattern names ("https://*.bank.com/*" → "bank.com"); None for all-sites patterns."""
    if pattern in ALL_SITES:
        return None
    found = _HOST_IN_PATTERN.search(pattern)
    return found.group(1).lower() if found else None


def within(host: str, domain: str) -> bool:
    """Whether ``host`` is ``domain`` or one of its subdomains."""
    return host == domain or host.endswith(f".{domain}")


def detect_screenshot_capture(manifest: Dict, extension_dir: str) -> Dict[str, Any]:
    """Capture permissions, capture libraries named in content scripts, and capture library files."""
    method = None
    evidence: List[Dict[str, Any]] = []

    declared, optional = manifest.get("permissions", []), manifest.get("optional_permissions", [])
    for permission in _CAPTURE_PERMISSIONS:
        if permission in declared:
            evidence.append({"permission": permission, "source": "manifest_permissions"})
            method = method or "Manifest permission"
        elif permission in optional:
            evidence.append({"permission": f"{permission} (optional)", "source": "manifest_permissions"})
            method = method or "Optional manifest permission"

    for script in manifest.get("content_scripts", []):
        for path in script.get("js", []):
            for library in _CAPTURE_LIBRARIES:
                if library in path.lower():
                    evidence.append({"file": path, "library": library, "source": "manifest_content_scripts"})
                    method = method or "Screenshot library in manifest"

    if extension_dir and os.path.exists(extension_dir):
        for root, _, names in os.walk(extension_dir):
            for name in names:
                if any(known in name.lower() for known in _CAPTURE_FILES):
                    evidence.append(
                        {"file": os.path.relpath(os.path.join(root, name), extension_dir), "source": "extracted_files"}
                    )
                    method = method or "Screenshot library file"

    detected = bool(evidence)
    return {
        "detected": detected,
        "detection_method": method or "Not detected",
        "evidence": evidence[:10],
        "risk_score": 1 if detected else 0,
        "description": (
            "Screenshot capture capability detected" if detected else "No screenshot capture capability detected"
        ),
    }
