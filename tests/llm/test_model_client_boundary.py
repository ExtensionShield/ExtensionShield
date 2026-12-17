"""Which code may reach a model.

Read from the source of every module in the package, so an import inside a
function counts as much as one at the top of a file.
"""

import ast
from pathlib import Path

PACKAGE = "extension_shield"
SOURCE = Path(__file__).resolve().parents[2] / "src" / PACKAGE
CLIENTS = f"{PACKAGE}.llm.clients"
# The one module outside the client package that may ask a model.
NARRATION = "core/narration.py"
# Libraries that talk to a provider. ``langchain_core`` only builds prompts and
# parses replies; ``langgraph`` runs the workflow.
PROVIDER_LIBRARIES = (
    "anthropic",
    "groq",
    "ibm_watsonx_ai",
    "langchain_anthropic",
    "langchain_community",
    "langchain_groq",
    "langchain_ibm",
    "langchain_ollama",
    "langchain_openai",
    "litellm",
    "ollama",
    "openai",
)
# The code that collects evidence and decides: none of it may read a model's text.
DECIDES = ("governance", "scoring")
WRITES_TEXT = (
    f"{PACKAGE}.llm",
    f"{PACKAGE}.core.narration",
    f"{PACKAGE}.core.summary_generator",
    f"{PACKAGE}.core.layer_details_generator",
    "langchain",
    "langchain_core",
)


def _modules():
    return sorted(path for path in SOURCE.rglob("*.py") if "__pycache__" not in path.parts)


def _imports(path):
    """Every module ``path`` imports, as absolute dotted names."""
    package = [PACKAGE, *path.relative_to(SOURCE).parts[:-1]]
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name
        elif isinstance(node, ast.ImportFrom):
            base = package[: len(package) - node.level + 1] if node.level else []
            module = ".".join([*base, *(node.module.split(".") if node.module else [])])
            yield module
            for alias in node.names:
                yield f"{module}.{alias.name}"


def _within(name, roots):
    return any(name == root or name.startswith(root + ".") for root in roots)


def _importers(roots, skip=()):
    """Modules, as paths under the package, that import anything under ``roots``."""
    found = set()
    for path in _modules():
        relative = path.relative_to(SOURCE).as_posix()
        if relative.startswith(tuple(skip)):
            continue
        if any(_within(name, roots) for name in _imports(path)):
            found.add(relative)
    return found


def test_the_imports_are_read():
    """The reader sees top-level, relative and in-function imports."""
    assert f"{PACKAGE}.llm.clients.fallback" in set(_imports(SOURCE / NARRATION))
    assert f"{PACKAGE}.governance.schemas" in set(_imports(SOURCE / "governance/facts_builder.py"))
    assert "langchain_openai" in set(_imports(SOURCE / "llm/clients/__init__.py"))


def test_only_the_narration_step_uses_the_model_clients():
    assert _importers([CLIENTS], skip=("llm/",)) == {NARRATION}


def test_only_the_client_package_talks_to_a_provider():
    assert _importers(PROVIDER_LIBRARIES) <= {"llm/clients/__init__.py"}


def test_the_code_that_decides_imports_nothing_that_writes_text():
    found = set()
    for path in _modules():
        relative = path.relative_to(SOURCE).as_posix()
        if relative.split("/")[0] in DECIDES:
            found |= {(relative, name) for name in _imports(path) if _within(name, WRITES_TEXT)}
    assert found == set()
