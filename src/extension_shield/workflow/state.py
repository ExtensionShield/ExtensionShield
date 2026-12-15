"""What the scan workflow carries from step to step."""

from enum import Enum
from typing import Dict, Optional

from typing_extensions import TypedDict


class WorkflowStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class WorkflowState(TypedDict):
    """One scan's state. Steps return only the keys they change.

    ``chrome_extension_path`` is the input: an extension id, a store URL or a
    local package. ``downloaded_crx_path`` is set only for a package the scan
    downloaded itself; cleanup deletes that file and keeps ``extension_dir``
    (the unpacked folder) for the report's file viewer. ``analysis_results``
    holds every analyzer's output. The governance keys hold the decision.
    """

    workflow_id: str
    chrome_extension_path: str
    extension_dir: Optional[str]
    downloaded_crx_path: Optional[str]
    artifact_identity: Optional[Dict]
    shadow_decisions: Optional[Dict]
    extension_metadata: Optional[Dict]
    manifest_data: Optional[Dict]
    analysis_results: Optional[Dict]
    executive_summary: Optional[Dict]
    impact_analysis: Optional[Dict]
    privacy_compliance: Optional[Dict]
    extracted_files: Optional[list]
    governance_bundle: Optional[Dict]
    governance_verdict: Optional[str]
    governance_report: Optional[Dict]
    governance_error: Optional[str]
    status: WorkflowStatus
    start_time: Optional[str]
    end_time: Optional[str]
    error: Optional[str]
