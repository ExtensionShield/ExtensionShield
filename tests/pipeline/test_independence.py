"""A scan needs no LangGraph: read from the source, and checked in a fresh process.

The steps and the typed coordinator import nothing from LangGraph, LangChain or
LangSmith, and no module of the package imports LangGraph. Narration still
reaches a model through llm/clients, which uses LangChain; that stays until
narration is replaced, and is the one way a scan loads it.
"""

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[2] / "src" / "extension_shield"
FRAMEWORKS = ("langgraph", "langchain", "langchain_core", "langsmith")
FRAMEWORK_FREE = [
    *sorted((SOURCE / "pipeline").glob("*.py")),
    SOURCE / "workflow" / "nodes.py",
    SOURCE / "workflow" / "governance_nodes.py",
    SOURCE / "workflow" / "node_types.py",
    SOURCE / "workflow" / "state.py",
]


def _imported(path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            yield node.module


def test_the_steps_and_the_coordinator_import_no_framework():
    found = {
        str(path.relative_to(SOURCE)): sorted(
            name for name in _imported(path) if name.split(".")[0] in FRAMEWORKS
        )
        for path in FRAMEWORK_FREE
    }
    assert {path: names for path, names in found.items() if names} == {}


def test_nothing_imports_langgraph():
    importers = sorted(
        str(path.relative_to(SOURCE))
        for path in SOURCE.rglob("*.py")
        if any(name.split(".")[0] == "langgraph" for name in _imported(path))
    )
    assert importers == []


def test_a_scan_runs_without_loading_langgraph():
    """A fresh interpreter imports what a scan runs, runs one to its first refusal, and looks."""
    script = (
        "import json, sys\n"
        "from extension_shield.pipeline.select import build_pipeline\n"
        "state = build_pipeline().invoke("
        "{'workflow_id': 'w', 'chrome_extension_path': 'not a package', 'status': 'pending'})\n"
        "print(json.dumps({'status': state.get('status'), "
        "'loaded': sorted({m.split('.')[0] for m in sys.modules} & {'langgraph', 'langchain', "
        "'langchain_core', 'langsmith'})}))\n"
    )
    env = {**os.environ, "PYTHON_DOTENV_DISABLED": "1"}
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, env=env, check=True
    )
    answer = json.loads(done.stdout.strip().splitlines()[-1])
    assert answer["status"] == "failed"
    # The narration step's model client brings LangChain; LangGraph never loads.
    assert "langgraph" not in answer["loaded"]
