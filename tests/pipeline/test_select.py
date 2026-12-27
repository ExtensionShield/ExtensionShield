"""Every scan runs the typed coordinator, whatever the SCAN_PIPELINE setting says."""

import pytest

from extension_shield.api import main
from extension_shield.pipeline import select
from extension_shield.pipeline.coordinator import TypedPipeline

# Not set, empty, the three values it once had, and a mistyped one.
SETTINGS = [None, "", "langgraph", "typed", " Compare ", "compare-0c4a1e"]


@pytest.fixture(params=SETTINGS, ids=repr)
def setting(request, monkeypatch):
    if request.param is None:
        monkeypatch.delenv("SCAN_PIPELINE", raising=False)
    else:
        monkeypatch.setenv("SCAN_PIPELINE", request.param)
    return request.param


@pytest.mark.usefixtures("setting")
def test_every_setting_builds_the_typed_coordinator():
    assert isinstance(select.build_pipeline(), TypedPipeline)


@pytest.mark.usefixtures("setting")
def test_the_startup_line_names_the_path_and_never_the_settings_text():
    assert select.startup_line() == "[SCAN_PIPELINE] path=typed"


def test_the_api_builds_its_scan_and_logs_its_line_from_here():
    assert main.build_pipeline is select.build_pipeline
    assert main.startup_line is select.startup_line
