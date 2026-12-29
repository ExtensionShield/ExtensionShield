"""How many files a scan reads at the same time (scanning.semgrep_jobs)."""

import threading
import time
from pathlib import Path

import pytest

from extension_shield.core.analyzers import sast
from extension_shield.core.analyzers.sast import JavaScriptAnalyzer


def _scan(monkeypatch, tmp_path, count, at_once, **scanning):
    """Scan ``count`` files with these settings and return the size of each batch.
    All batches together have to read ``at_once`` files at the same time, never more."""
    files = [str(tmp_path / f"{n:02}.js") for n in range(count)]
    for path in files:
        Path(path).write_text("var a = 1;\n")
    changed, now, most, sizes = threading.Condition(), [0], [0], []

    def run(_semgrep, file_paths, _config, _timeout, _as_script, jobs=1):
        with changed:
            now[0] += jobs
            most[0] = max(most[0], now[0])
            sizes.append(len(file_paths))
            changed.notify_all()
            changed.wait_for(lambda: most[0] >= at_once, timeout=5)
        time.sleep(0.02)  # one that should have waited would start now
        with changed:
            now[0] -= jobs
        return {"results": [], "scan_error": None}

    monkeypatch.setattr(JavaScriptAnalyzer, "_resolve_semgrep_executable", staticmethod(lambda: "semgrep"))
    monkeypatch.setattr(JavaScriptAnalyzer, "_invoke_semgrep", staticmethod(run))
    analyzer = JavaScriptAnalyzer()
    analyzer.sast_config = {"scanning": scanning}
    analyzer._scan(files, str(tmp_path), frozenset())
    assert most[0] == at_once
    return sizes


@pytest.mark.parametrize("jobs, at_once", [(1, 1), (2, 2), (3, 3), (4, 4), (8, 8), (11, 8)])
def test_all_batches_together_keep_to_the_setting(monkeypatch, tmp_path, jobs, at_once):
    # The split into batches does not depend on the setting.
    assert _scan(monkeypatch, tmp_path, 12, at_once, semgrep_jobs=jobs) == [3, 3, 3, 3]


@pytest.mark.parametrize(
    "count, at_once, one_run",
    [(3, 5, {}), (9, 5, {"parallel_enabled": False}), (9, 1, {"parallel_enabled": False, "batch_enabled": False})],
    ids=["few files", "one batch", "file by file"],
)
def test_a_run_on_its_own_gets_all_jobs(monkeypatch, tmp_path, count, at_once, one_run):
    _scan(monkeypatch, tmp_path, count, at_once, semgrep_jobs=5, **one_run)


@pytest.mark.parametrize("setting", [{}, *({"semgrep_jobs": said} for said in (0, -3, None, "4", True))])
def test_without_a_number_the_usable_cores_count(monkeypatch, tmp_path, setting):
    monkeypatch.setattr(sast, "usable_cores", lambda: 2)
    _scan(monkeypatch, tmp_path, 12, 2, **setting)


def test_semgrep_is_told_how_many_files_to_read_at_once(monkeypatch, tmp_path):
    commands = []

    def run(command, **_):
        commands.append(command)
        raise OSError("not started")

    monkeypatch.setattr(sast.subprocess, "run", run)
    with pytest.raises(OSError):
        JavaScriptAnalyzer._invoke_semgrep("semgrep", [str(tmp_path / "a.js")], "rules.yaml", 5, frozenset(), 3)
    assert commands[0][commands[0].index("--jobs") + 1] == "3"
