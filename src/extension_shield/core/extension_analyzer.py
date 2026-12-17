"""Runs every analyzer on one extension, side by side."""

import concurrent.futures
from typing import Dict, List, Optional

from extension_shield.core import analyzer_runs
from extension_shield.core.analyzers.chromestats import ChromeStatsAnalyzer
from extension_shield.core.analyzers.entropy import EntropyAnalyzer
from extension_shield.core.analyzers.permissions import PermissionsAnalyzer
from extension_shield.core.analyzers.sast import JavaScriptAnalyzer


class ExtensionAnalyzer:
    """Each analyzer runs in its own thread. One that fails gives None; the others
    still report. Every analyzer is waited for: none is stopped, and one that is
    slow is recorded as late (core/analyzer_runs.py). After ``analyze``, ``runs``
    holds one record for each analyzer. No analyzer uses a model: its thread
    holds no permit for one, whatever the scan."""

    def __init__(self, extension_dir: str, manifest: Optional[Dict] = None, metadata: Optional[Dict] = None):
        self.extension_dir = extension_dir
        self.manifest = manifest
        self.metadata = metadata
        self.permissions_analyzer = PermissionsAnalyzer()
        self.javascript_analyzer = JavaScriptAnalyzer()
        self.entropy_analyzer = EntropyAnalyzer()
        self.chromestats_analyzer = ChromeStatsAnalyzer()
        self.runs: List[Dict] = []

    def analyze(self) -> Optional[Dict]:
        """Result key → that analyzer's output (None on failure)."""
        files = {"extension_dir": self.extension_dir, "manifest": self.manifest}
        with_metadata = {**files, "metadata": self.metadata}
        jobs = {
            "permissions_analysis": (self.permissions_analyzer, files),
            "javascript_analysis": (self.javascript_analyzer, files),
            "entropy_analysis": (self.entropy_analyzer, with_metadata),
            "chromestats_analysis": (self.chromestats_analyzer, with_metadata),
        }
        results: Dict[str, Optional[Dict]] = {}
        self.runs = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            running = {
                pool.submit(analyzer_runs.run, key, analyzer, kwargs): key
                for key, (analyzer, kwargs) in jobs.items()
            }
            for future in concurrent.futures.as_completed(running):
                results[running[future]], finished = future.result()
                self.runs.append(finished)
        self.runs = analyzer_runs.one_per_analyzer(self.runs)
        return results
