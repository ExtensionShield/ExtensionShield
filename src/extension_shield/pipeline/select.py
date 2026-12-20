"""Which coordinator a scan runs through: the ``SCAN_PIPELINE`` setting.

``langgraph`` (the default) runs the LangGraph graph, as before. ``typed`` runs
the typed coordinator. ``compare`` runs the graph, serves its result, and
checks the typed coordinator against it (pipeline/compare.py). Any other value
is logged and read as ``langgraph``, so a mistyped setting never moves a scan
to the new path. The typed path never imports LangGraph; the other two import
workflow/graph.py when a scan asks for them.
"""

import logging
import os
from typing import Optional

from extension_shield.pipeline.types import PipelineMode

logger = logging.getLogger(__name__)

SETTING = "SCAN_PIPELINE"


def _named(raw: Optional[str]) -> Optional[PipelineMode]:
    """The mode ``raw`` names: langgraph when it is empty, None when it names no mode."""
    text = (raw or "").strip().lower()
    if not text:
        return PipelineMode.LANGGRAPH
    try:
        return PipelineMode(text)
    except ValueError:
        return None


def pipeline_mode(value: Optional[str] = None) -> PipelineMode:
    """The mode ``value`` names, or the ``SCAN_PIPELINE`` setting when ``value`` is None."""
    raw = os.environ.get(SETTING, "") if value is None else value
    mode = _named(raw)
    if mode is None:
        logger.warning("%s=%r is not langgraph, typed or compare; using langgraph", SETTING, raw)
        return PipelineMode.LANGGRAPH
    return mode


def startup_line() -> str:
    """The line the service logs when it starts: the path scans run through.

    It names one of langgraph, typed and compare, and never repeats the
    setting's own text.
    """
    mode = _named(os.environ.get(SETTING, ""))
    if mode is None:
        return f"[{SETTING}] path={PipelineMode.LANGGRAPH.value} (the setting names no path)"
    return f"[{SETTING}] path={mode.value}"


def build_pipeline(mode: Optional[PipelineMode] = None):
    """What a scan runs through. ``await built.ainvoke(initial_state)`` gives the final state."""
    mode = pipeline_mode() if mode is None else mode
    if mode is PipelineMode.TYPED:
        from extension_shield.pipeline.coordinator import TypedPipeline

        return TypedPipeline()
    if mode is PipelineMode.COMPARE:
        from extension_shield.pipeline.compare import ComparePipeline

        return ComparePipeline()
    from extension_shield.workflow.graph import build_graph

    return build_graph()
