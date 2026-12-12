"""The scan workflow as a langgraph state graph.

Steps choose their successor themselves (each returns a Command), so the graph
only registers them and names the entry step.
"""

from langgraph.graph import StateGraph

from extension_shield.workflow import node_types as step
from extension_shield.workflow import nodes
from extension_shield.workflow.governance_nodes import governance_node
from extension_shield.workflow.state import WorkflowState

STEPS = {
    step.EXTENSION_PATH_ROUTING_NODE: nodes.extension_path_routing_node,
    step.EXTENSION_METADATA_NODE: nodes.extension_metadata_node,
    step.CHROMESTATS_DOWNLOADER_NODE: nodes.chromestats_downloader_node,
    step.EXTENSION_DOWNLOADER_NODE: nodes.extension_downloader_node,
    step.MANIFEST_PARSER_NODE: nodes.manifest_parser_node,
    step.EXTENSION_ANALYZER_NODE: nodes.extension_analyzer_node,
    step.SUMMARY_GENERATION_NODE: nodes.summary_generation_node,
    step.IMPACT_ANALYSIS_NODE: nodes.impact_analysis_node,
    step.PRIVACY_COMPLIANCE_NODE: nodes.privacy_compliance_node,
    step.GOVERNANCE_NODE: governance_node,
    step.CLEANUP_NODE: nodes.cleanup_node,
}


def build_graph():
    """Compile the scan workflow."""
    graph = StateGraph(WorkflowState)
    for name, run in STEPS.items():
        graph.add_node(name, run)
    graph.set_entry_point(step.EXTENSION_PATH_ROUTING_NODE)
    return graph.compile()
