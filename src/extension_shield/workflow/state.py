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
    local package. ``scan_source`` says where the request came from: "webstore"
    for a published listing, "upload" for a private upload; only a store scan
    may use a model. ``intake`` names the package's exact bytes (core/intake.py)
    and is set before anything opens the package. ``artifact_identity`` is what
    was read from those bytes afterwards: container and signature.
    ``downloaded_crx_path`` is set only for a package the scan
    downloaded itself; cleanup deletes that file and keeps ``extension_dir``
    (the unpacked folder) for the report's file viewer. ``package_notes`` holds
    what the rules on trial noted about the package (core/package_notes.py):
    stored with the facts, read by nothing that decides. ``analysis_results``
    holds every analyzer's output. ``analyzer_runs`` holds one record for each
    analyzer's run (core/analyzer_runs.py): reported and stored with the scan,
    read by nothing that decides. ``listing_lookup`` holds the store listing the
    lookup step read for a store scan the metadata step left without one
    (workflow/nodes.py); the decision step reads it, and it is not stored or
    shown. The governance keys hold the decision.
    ``evidence_record`` holds what the decision rests on, hashed
    (governance/evidence_record.py): written after the decision, sealed by the
    last step and stored with the scan; nothing that decides reads it.
    ``narration`` holds the report text a model wrote after the decision, for a
    store scan only; nothing that decides reads it.
    """

    workflow_id: str
    chrome_extension_path: str
    scan_source: Optional[str]
    extension_dir: Optional[str]
    downloaded_crx_path: Optional[str]
    intake: Optional[Dict]
    artifact_identity: Optional[Dict]
    shadow_decisions: Optional[Dict]
    extension_metadata: Optional[Dict]
    manifest_data: Optional[Dict]
    package_notes: Optional[list]
    analysis_results: Optional[Dict]
    analyzer_runs: Optional[list]
    privacy_compliance: Optional[Dict]
    listing_lookup: Optional[Dict]
    extracted_files: Optional[list]
    governance_bundle: Optional[Dict]
    governance_verdict: Optional[str]
    governance_report: Optional[Dict]
    governance_error: Optional[str]
    evidence_record: Optional[Dict]
    narration: Optional[Dict]
    status: WorkflowStatus
    start_time: Optional[str]
    end_time: Optional[str]
    error: Optional[str]
