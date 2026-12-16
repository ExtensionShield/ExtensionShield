"""Runs every analyzer on one extension, side by side."""

import concurrent.futures
import contextvars
import logging
from typing import Dict, Optional

from extension_shield.core.analyzers.chromestats import ChromeStatsAnalyzer
from extension_shield.core.analyzers.entropy import EntropyAnalyzer
from extension_shield.core.analyzers.permissions import PermissionsAnalyzer
from extension_shield.core.analyzers.sast import JavaScriptAnalyzer
from extension_shield.core.analyzers.webstore import WebstoreAnalyzer

logger = logging.getLogger(__name__)

# Seconds to wait for one analyzer's result once the others are collected.
_ANALYZER_TIMEOUT = 30


class ExtensionAnalyzer:
    """Each analyzer runs in its own thread. One that fails or times out gives None;
    the others still report. A thread carries its caller's context, so an analyzer
    may call a model only when the caller may."""

    def __init__(self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None):
        self.extension_dir = extension_dir
        self.manifest = manifest
        self.metadata = metadata
        self.permissions_analyzer = PermissionsAnalyzer()
        self.javascript_analyzer = JavaScriptAnalyzer()
        self.webstore_analyzer = WebstoreAnalyzer()
        self.entropy_analyzer = EntropyAnalyzer()
        self.chromestats_analyzer = ChromeStatsAnalyzer()

    def analyze(self) -> Optional[Dict]:
        """Result key → that analyzer's output (None on failure)."""
        files = {"extension_dir": self.extension_dir, "manifest": self.manifest}
        with_metadata = {**files, "metadata": self.metadata}
        jobs = {
            "permissions_analysis": (self.permissions_analyzer, files),
            "webstore_analysis": (self.webstore_analyzer, with_metadata),
            "javascript_analysis": (self.javascript_analyzer, files),
            "entropy_analysis": (self.entropy_analyzer, with_metadata),
            "chromestats_analysis": (self.chromestats_analyzer, with_metadata),
        }
        results: Dict[str, Optional[Dict]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            running = {
                pool.submit(contextvars.copy_context().run, analyzer.analyze, **kwargs): key
                for key, (analyzer, kwargs) in jobs.items()
            }
            for future in concurrent.futures.as_completed(running):
                key = running[future]
                try:
                    results[key] = future.result(timeout=_ANALYZER_TIMEOUT)
                except concurrent.futures.TimeoutError:
                    logger.warning("Analyzer %s timed out after %ds", key, _ANALYZER_TIMEOUT)
                    results[key] = None
                except Exception as exc:
                    logger.warning("Analyzer %s failed: %s", key, exc)
                    results[key] = None
        return results
