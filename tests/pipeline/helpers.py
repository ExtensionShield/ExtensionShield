"""Scanning the sample package in the pipeline tests: settings, routes and comparison."""

import json
from contextlib import ExitStack, contextmanager
from unittest.mock import patch

import pytest

from extension_shield.core.config import get_settings
from extension_shield.core.narration import STORE_SCAN, UPLOAD_SCAN
from scripts.scoring import evidence_bundles as eb
from tests.provider_stub import outside_network_refused

STORE_ID = "abcdefghijklmnopabcdefghijklmnop"

# Every setting that can give a scan a model. With none of them set, each provider in the
# default chain fails before it sends anything, whatever the environment held (CI sets a
# placeholder OpenAI key).
MODEL_SETTINGS = (
    "LLM_PROVIDER",
    "LLM_PROVIDER_PRIMARY",
    "LLM_FALLBACK_CHAIN",
    "OPENAI_API_KEY",
    "GROQ_API_KEY",
    "RITS_API_KEY",
    "RITS_API_BASE_URL",
    "WATSONX_API_KEY",
    "WATSONX_PROJECT_ID",
    "WATSONX_API_ENDPOINT",
    "OLLAMA_BASE_URL",
)


@contextmanager
def scan_settings(work, env=None, provider=None):
    """Storage under ``work``, no chrome-stats key, and no model unless ``provider`` is given."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv("EXTENSION_STORAGE_PATH", str(work / "storage"))
        mp.delenv("CHROMESTATS_API_KEY", raising=False)
        if provider is None:
            for name in MODEL_SETTINGS:
                mp.delenv(name, raising=False)
        else:
            provider.configure(mp)
        for key, value in (env or {}).items():
            mp.setenv(key, value)
        get_settings.cache_clear()
        try:
            yield
        finally:
            get_settings.cache_clear()
    get_settings.cache_clear()


def initial_state(work, route, data):
    """The state a scan of ``data`` down ``route`` starts with; writes fresh package copies."""
    package = work / "packages" / f"{STORE_ID}.zip"
    upload = work / "upload" / "sample.zip"
    for path in (package, upload):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)  # a fresh copy each run: cleanup may delete it
    (work / "download").mkdir(exist_ok=True)
    if route == "store":
        return eb.initial_state(STORE_ID, eb.STORE_URL.format(STORE_ID), STORE_SCAN)
    if route == "upload":
        return eb.initial_state("sample-upload", str(upload), UPLOAD_SCAN)
    return eb.initial_state("sample-upload", "not a package", UPLOAD_SCAN)


@contextmanager
def scanning(work, change=None, provider=None):
    """Network refused, the store answered from ``work``, and ``change`` applied. Yields attempts."""
    change = change or {}
    with ExitStack() as stack:
        stack.enter_context(scan_settings(work, change.get("env"), provider))
        attempts = stack.enter_context(outside_network_refused())
        stack.enter_context(
            eb.recorded_store(work / "packages" / f"{STORE_ID}.zip", None, work / "download")
        )
        if "attr" in change:
            stack.enter_context(patch.object(*change["attr"]))
        yield attempts


def as_text(state, work):
    """``state`` as JSON, with this run's unpacked folder and work folder named alike in every run."""
    text = json.dumps(state, default=str, sort_keys=True)
    folders = [state.get("extension_dir"), str(work)]
    for folder, name in zip(folders, ("<unpacked>", "<work>")):
        if folder:
            text = text.replace(json.dumps(folder)[1:-1], name)
    return json.loads(text)
