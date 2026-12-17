"""
Impact Analyzer

Capability flags and network evidence for the report's impact cards, read from
the manifest and the analyzer results. The cards' text is the report's own
(``report_view_model``).
"""

import re
from typing import Dict, Optional, Any, List
from urllib.parse import urlparse

from extension_shield.core.prompt_helpers import is_url_pattern


class ImpactAnalyzer:
    """Computes capability flags and network evidence from capabilities and scope."""

    NETWORK_KEYS = [
        "network_analysis",
        "network_behavior",
        "third_party_api_analysis",
        "urls_analysis",
    ]

    def capability_flags(
        self,
        manifest: Dict[str, Any],
        analysis_results: Dict[str, Any],
        host_access_summary: Dict[str, Any],
    ) -> Dict[str, bool]:
        """The capability flags of an extension, from its manifest and the analyzer results."""
        return self._compute_capability_flags(
            manifest=manifest,
            analysis_results=analysis_results,
            host_access_summary=host_access_summary,
            external_domains=self._extract_external_domains(analysis_results),
            network_evidence=self._extract_network_evidence_from_sast(
                analysis_results.get("javascript_analysis")
            ),
        )

    def _extract_external_domains(self, analysis_results: Dict[str, Any]) -> List[str]:
        """Extract external domains from any available network analysis payload."""
        payload = None
        for key in self.NETWORK_KEYS:
            if analysis_results.get(key):
                payload = analysis_results.get(key)
                break

        if payload is None:
            return []

        if isinstance(payload, list):
            raw_domains = payload
        elif isinstance(payload, dict):
            raw_domains = payload.get("domains", [])
        else:
            return []

        if not isinstance(raw_domains, list):
            return []

        domains: List[str] = []
        for domain in raw_domains:
            if not isinstance(domain, str) or not domain.strip():
                continue
            parsed = urlparse(domain if "://" in domain else f"https://{domain}")
            hostname = parsed.hostname
            if hostname:
                domains.append(hostname.lower())

        # Dedupe and cap
        return list(dict.fromkeys(domains))[:100]

    @staticmethod
    def _extract_network_evidence_from_sast(javascript_analysis: Any) -> List[Dict[str, Any]]:
        """
        Extract a small set of network evidence objects from SAST findings.

        This is used as optional evidence for `impact_analysis` to avoid over-claiming
        external sharing when no evidence is provided.
        """
        if not isinstance(javascript_analysis, dict):
            return []

        sast_findings = javascript_analysis.get("sast_findings") or {}
        if not isinstance(sast_findings, dict):
            return []

        url_re = re.compile(r"https?://[^\s\"')`]+", re.IGNORECASE)
        evidence: List[Dict[str, Any]] = []

        for file_path, findings in sast_findings.items():
            if not isinstance(findings, list):
                continue
            for finding in findings:
                if not isinstance(finding, dict):
                    continue

                check_id = str(finding.get("check_id", "")).lower()
                extra = finding.get("extra") or {}
                message = str(extra.get("message", ""))
                category = str((extra.get("metadata") or {}).get("category", "")).lower()

                is_networkish = (
                    "third_party" in check_id
                    or "external_api" in check_id
                    or "third-party" in category
                    or "external domains" in message.lower()
                )
                if not is_networkish:
                    continue

                url_match = url_re.search(message) or url_re.search(str(extra.get("lines", "")))
                url = url_match.group(0) if url_match else None
                domain_match = re.search(
                    r"https?://([a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+)",
                    url or "",
                    re.IGNORECASE,
                )
                domain = domain_match.group(1).lower() if domain_match else None

                evidence.append(
                    {
                        "source": "sast",
                        "check_id": finding.get("check_id"),
                        "file": file_path,
                        "line": (finding.get("start") or {}).get("line"),
                        "message": message[:200],
                        "url": (url[:200] if isinstance(url, str) else None),
                        "domain": domain,
                    }
                )

        return evidence[:20]

    def _compute_capability_flags(
        self,
        manifest: Dict[str, Any],
        analysis_results: Dict[str, Any],
        host_access_summary: Dict[str, Any],
        external_domains: List[str],
        network_evidence: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, bool]:
        """Compute deterministic capability flags for impact analysis."""
        permissions = manifest.get("permissions", []) or []
        api_permissions = [
            p for p in permissions
            if isinstance(p, str) and not is_url_pattern(p)
        ]
        host_scope_label = host_access_summary.get("host_scope_label", "NONE")

        content_scripts = manifest.get("content_scripts", []) or []
        web_accessible_resources = manifest.get("web_accessible_resources", []) or []

        screenshot_analysis = (
            analysis_results.get("permissions_analysis", {}) or {}
        ).get("screenshot_capture_analysis", {}) or {}
        screenshot_detected = bool(screenshot_analysis.get("detected", False))

        has_content_scripts = bool(content_scripts)
        has_web_accessible_resources = bool(web_accessible_resources)
        can_read_sites = host_scope_label in ("ALL_WEBSITES", "MULTI_DOMAIN", "SINGLE_DOMAIN")

        # Evidence-based external domain connection check
        network_evidence = network_evidence or []
        has_externally_connectable = bool(manifest.get("externally_connectable"))
        can_connect_external = (
            bool(external_domains) or 
            bool(network_evidence) or 
            has_externally_connectable
        )

        return {
            # Data access
            "can_read_all_sites": host_scope_label == "ALL_WEBSITES",
            "can_read_specific_sites": host_scope_label in ("SINGLE_DOMAIN", "MULTI_DOMAIN"),
            "can_read_page_content": can_read_sites or has_content_scripts,
            "can_read_cookies": "cookies" in api_permissions,
            "can_read_history": "history" in api_permissions,
            "can_read_clipboard": "clipboardRead" in api_permissions,
            "can_read_downloads": "downloads" in api_permissions,
            "can_read_tabs": "tabs" in api_permissions or "activeTab" in api_permissions,
            "can_capture_screenshots": screenshot_detected or any(
                p in api_permissions for p in ["desktopCapture", "tabCapture"]
            ),
            # Browser control
            "can_modify_page_content": has_content_scripts or any(
                p in api_permissions for p in ["scripting", "activeTab"]
            ),
            "can_inject_scripts": has_content_scripts or "scripting" in api_permissions,
            "can_block_or_modify_network": any(
                p in api_permissions
                for p in [
                    "webRequest",
                    "webRequestBlocking",
                    "declarativeNetRequest",
                    "declarativeNetRequestWithHostAccess",
                ]
            ),
            "can_manage_extensions": "management" in api_permissions,
            "can_control_proxy": "proxy" in api_permissions,
            "can_debugger": "debugger" in api_permissions,
            # External sharing - evidence-based
            "can_connect_external_domains": can_connect_external,
            "has_external_domains": bool(external_domains),
            "has_externally_connectable": has_externally_connectable,
            "has_web_accessible_resources": has_web_accessible_resources,
        }
