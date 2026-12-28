"""Fixtures for the analyzer tests."""

import json
import subprocess

import pytest

from extension_shield.core.analyzers.sast import JavaScriptAnalyzer


@pytest.fixture
def no_matches(monkeypatch):
    """A Semgrep that reads every file and reports nothing."""

    def answer(command, **_):
        scanned = [part for part in command if part.endswith(".js")]
        report = {"results": [], "errors": [], "paths": {"scanned": scanned}}
        return subprocess.CompletedProcess(command, 0, json.dumps(report), "")

    monkeypatch.setattr(JavaScriptAnalyzer, "_is_semgrep_installed", staticmethod(lambda: True))
    monkeypatch.setattr(JavaScriptAnalyzer, "_resolve_semgrep_executable", staticmethod(lambda: "semgrep"))
    monkeypatch.setattr("extension_shield.core.analyzers.sast.subprocess.run", answer)
