"""Names of the scan workflow's steps, and what a step returns.

A step is a plain function of the scan's state. It returns a ``Step``: the name
of the step to run next, or ``END``, and the state keys it changes. Nothing
here depends on the coordinator that runs the steps: the LangGraph graph
(workflow/graph.py) and the typed coordinator (pipeline/coordinator.py) run the
same functions.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional

EXTENSION_PATH_ROUTING_NODE = "extension_path_routing_node"
EXTENSION_METADATA_NODE = "extension_metadata_node"
CHROMESTATS_DOWNLOADER_NODE = "chromestats_downloader_node"
EXTENSION_DOWNLOADER_NODE = "extension_downloader_node"
MANIFEST_PARSER_NODE = "manifest_parser_node"
EXTENSION_ANALYZER_NODE = "extension_analyzer_node"
PRIVACY_COMPLIANCE_NODE = "privacy_compliance_node"
LISTING_LOOKUP_NODE = "listing_lookup_node"
GOVERNANCE_NODE = "governance_node"
NARRATION_NODE = "narration_node"
CLEANUP_NODE = "cleanup_node"

# The scan ends after the step that names this. It is the same text LangGraph
# uses for its END, so the graph passes it through unchanged.
END = "__end__"


@dataclass(frozen=True)
class Step:
    """What a step returns: the next step, and the state keys it changes (None for none)."""

    goto: str
    update: Optional[Dict[str, Any]] = None
