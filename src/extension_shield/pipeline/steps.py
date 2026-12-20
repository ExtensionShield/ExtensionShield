"""The scan's steps by name, as every coordinator runs them.

The LangGraph graph (workflow/graph.py) and the typed coordinator
(pipeline/coordinator.py) register the same functions under the same names and
start at the same step. Each step chooses its successor itself, so the order is
the steps' own:

    route → (store page → package) | chrome-stats package | local package
          → manifest → analyzers → privacy → listing lookup → governance
          → narration → cleanup

Cleanup is told which coordinator runs it, so the evidence record it seals
names the path that wrote it (ADR 0007 §4.7). ``STEPS`` are the steps as the
LangGraph graph runs them, and ``TYPED_STEPS`` as the typed coordinator does;
nothing else differs.
"""

from typing import Callable, Dict

from extension_shield.pipeline.types import PipelineMode
from extension_shield.workflow import node_types as step
from extension_shield.workflow import nodes
from extension_shield.workflow.governance_nodes import governance_node
from extension_shield.workflow.node_types import Step

StepFunction = Callable[[dict], Step]


def steps_for(coordinator: str) -> Dict[str, StepFunction]:
    """The scan's steps as ``coordinator`` (``langgraph`` or ``typed``) runs them."""
    return {
        step.EXTENSION_PATH_ROUTING_NODE: nodes.extension_path_routing_node,
        step.EXTENSION_METADATA_NODE: nodes.extension_metadata_node,
        step.CHROMESTATS_DOWNLOADER_NODE: nodes.chromestats_downloader_node,
        step.EXTENSION_DOWNLOADER_NODE: nodes.extension_downloader_node,
        step.MANIFEST_PARSER_NODE: nodes.manifest_parser_node,
        step.EXTENSION_ANALYZER_NODE: nodes.extension_analyzer_node,
        step.PRIVACY_COMPLIANCE_NODE: nodes.privacy_compliance_node,
        step.LISTING_LOOKUP_NODE: nodes.listing_lookup_node,
        step.GOVERNANCE_NODE: governance_node,
        step.NARRATION_NODE: nodes.narration_node,
        step.CLEANUP_NODE: nodes.cleanup_step(coordinator),
    }


STEPS: Dict[str, StepFunction] = steps_for(PipelineMode.LANGGRAPH.value)
TYPED_STEPS: Dict[str, StepFunction] = steps_for(PipelineMode.TYPED.value)

ENTRY = step.EXTENSION_PATH_ROUTING_NODE
