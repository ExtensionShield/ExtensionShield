"""The scan workflow as a langgraph state graph.

Steps choose their successor themselves (each returns a Step, workflow/node_types.py),
so the graph only registers them, as LangGraph Commands, and names the entry
step. This is the only module that imports LangGraph. The typed coordinator
(pipeline/coordinator.py) runs the same steps without it.
"""

from typing import Mapping, Optional

from langgraph.graph import StateGraph
from langgraph.types import Command

from extension_shield.pipeline.steps import ENTRY, STEPS, StepFunction
from extension_shield.workflow.state import WorkflowState

__all__ = ["STEPS", "build_graph"]


def _as_node(run: StepFunction):
    """``run`` as LangGraph calls it: the same state in, its Step returned as a Command."""

    def node(state: WorkflowState) -> Command:
        result = run(state)
        return Command(goto=result.goto, update=result.update)

    node.__name__ = run.__name__
    node.__qualname__ = run.__qualname__
    node.__doc__ = run.__doc__
    return node


def build_graph(steps: Optional[Mapping[str, StepFunction]] = None):
    """Compile the scan workflow. ``steps`` replaces the step functions, by name (compare mode)."""
    graph = StateGraph(WorkflowState)
    for name, run in (STEPS if steps is None else steps).items():
        graph.add_node(name, _as_node(run))
    graph.set_entry_point(ENTRY)
    return graph.compile()
