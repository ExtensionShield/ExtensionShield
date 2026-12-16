"""Only a scan of a published store listing may use a model."""

import pytest

from extension_shield.core.narration import (
    STORE_SCAN,
    UPLOAD_SCAN,
    model_calls,
    model_calls_allowed,
)
from extension_shield.llm.clients.permit import ModelCallNotPermitted, require_permit

STORE_ID = "abcdefghijklmnopabcdefghijklmnop"
STORE_URL = f"https://chromewebstore.google.com/detail/sample/{STORE_ID}"
UPLOADED = "/srv/results/5f0c1c1e-upload.zip"


@pytest.mark.parametrize("path", [STORE_URL, STORE_ID])
def test_a_store_scan_may_use_a_model(path):
    assert model_calls_allowed({"scan_source": STORE_SCAN, "chrome_extension_path": path})


@pytest.mark.parametrize(
    "state",
    [
        {"scan_source": UPLOAD_SCAN, "chrome_extension_path": UPLOADED},
        # Either sign of an upload is enough to refuse.
        {"scan_source": UPLOAD_SCAN, "chrome_extension_path": STORE_URL},
        {"scan_source": STORE_SCAN, "chrome_extension_path": UPLOADED},
        # A scan that does not say where it came from is refused.
        {"chrome_extension_path": STORE_URL},
        {"scan_source": None, "chrome_extension_path": STORE_URL},
        {"scan_source": STORE_SCAN},
        {"scan_source": STORE_SCAN, "chrome_extension_path": None},
        {},
    ],
)
def test_anything_else_may_not(state):
    assert not model_calls_allowed(state)


def test_a_store_scan_gets_a_permit_for_the_block_only():
    with model_calls({"scan_source": STORE_SCAN, "chrome_extension_path": STORE_URL}) as allowed:
        assert allowed
        require_permit()
    with pytest.raises(ModelCallNotPermitted):
        require_permit()


def test_an_upload_gets_no_permit():
    with model_calls({"scan_source": UPLOAD_SCAN, "chrome_extension_path": UPLOADED}) as allowed:
        assert not allowed
        with pytest.raises(ModelCallNotPermitted):
            require_permit()


class _Probe:
    """Stands in for an analyzer and reports whether its thread may call a model."""

    def analyze(self, **_kwargs):
        try:
            require_permit()
        except ModelCallNotPermitted:
            return {"permitted": False}
        return {"permitted": True}


def _analyzer_permits(state):
    from extension_shield.core.extension_analyzer import ExtensionAnalyzer

    runner = ExtensionAnalyzer(extension_dir="unused", manifest={}, metadata=None)
    for name in vars(runner):
        if name.endswith("_analyzer"):
            setattr(runner, name, _Probe())
    with model_calls(state):
        return {result["permitted"] for result in runner.analyze().values()}


def test_the_analyzers_follow_the_scan():
    """Analyzers run in their own threads; each takes the scan's permit or lack of one."""
    assert _analyzer_permits({"scan_source": STORE_SCAN, "chrome_extension_path": STORE_URL}) == {
        True
    }
    assert _analyzer_permits({"scan_source": UPLOAD_SCAN, "chrome_extension_path": UPLOADED}) == {
        False
    }
