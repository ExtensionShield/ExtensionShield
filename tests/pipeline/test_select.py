"""The SCAN_PIPELINE setting picks the coordinator; anything unknown keeps LangGraph."""

import logging

import pytest

from extension_shield.api import main
from extension_shield.pipeline import select
from extension_shield.pipeline.compare import ComparePipeline
from extension_shield.pipeline.coordinator import TypedPipeline
from extension_shield.pipeline.types import PipelineMode


@pytest.mark.parametrize(
    "value, mode",
    [
        (None, PipelineMode.LANGGRAPH),
        ("", PipelineMode.LANGGRAPH),
        ("langgraph", PipelineMode.LANGGRAPH),
        ("typed", PipelineMode.TYPED),
        (" Typed ", PipelineMode.TYPED),
        ("compare", PipelineMode.COMPARE),
    ],
)
def test_the_setting_names_the_mode(monkeypatch, value, mode):
    if value is None:
        monkeypatch.delenv(select.SETTING, raising=False)
    else:
        monkeypatch.setenv(select.SETTING, value)
    assert select.pipeline_mode() is mode


def test_an_unknown_value_keeps_langgraph_and_says_so(monkeypatch, caplog):
    monkeypatch.setenv(select.SETTING, "new")
    with caplog.at_level(logging.WARNING, logger=select.__name__):
        assert select.pipeline_mode() is PipelineMode.LANGGRAPH
    assert "not langgraph, typed or compare" in caplog.text


def test_each_mode_builds_its_coordinator():
    assert type(select.build_pipeline(PipelineMode.LANGGRAPH)).__name__ == "CompiledStateGraph"
    assert isinstance(select.build_pipeline(PipelineMode.TYPED), TypedPipeline)
    assert isinstance(select.build_pipeline(PipelineMode.COMPARE), ComparePipeline)


def test_the_default_is_langgraph(monkeypatch):
    monkeypatch.delenv(select.SETTING, raising=False)
    assert type(select.build_pipeline()).__name__ == "CompiledStateGraph"


def test_the_api_builds_its_scan_through_the_setting():
    assert main.build_pipeline is select.build_pipeline


@pytest.mark.parametrize(
    "value, line",
    [
        (None, "[SCAN_PIPELINE] path=langgraph"),
        ("typed", "[SCAN_PIPELINE] path=typed"),
        (" Compare ", "[SCAN_PIPELINE] path=compare"),
        ("compare-0c4a1e", "[SCAN_PIPELINE] path=langgraph (the setting names no path)"),
    ],
)
def test_the_startup_line_names_the_path_and_never_the_settings_text(monkeypatch, value, line):
    if value is None:
        monkeypatch.delenv(select.SETTING, raising=False)
    else:
        monkeypatch.setenv(select.SETTING, value)
    assert select.startup_line() == line
    assert "0c4a1e" not in select.startup_line()


def test_the_api_logs_the_startup_line():
    assert main.startup_line is select.startup_line
