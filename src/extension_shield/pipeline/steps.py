"""The scan's steps by name, as every coordinator runs them.

The LangGraph graph (workflow/graph.py) and the typed coordinator
(pipeline/coordinator.py) register the same functions under the same names and
start at the same step. Each step chooses its successor itself, so the order is
the steps' own:

    route → (store page → package) | chrome-stats package | local package
          → manifest → analyzers → privacy → listing lookup → governance
          → narration → cleanup
"""

from typing import Callable, Dict

from extension_shield.workflow import node_types as step
from extension_shield.workflow import nodes
from extension_shield.workflow.governance_nodes import governance_node
from extension_shield.workflow.node_types import Step

StepFunction = Callable[[dict], Step]

STEPS: Dict[str, StepFunction] = {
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
    step.CLEANUP_NODE: nodes.cleanup_node,
}

ENTRY = step.EXTENSION_PATH_ROUTING_NODE
