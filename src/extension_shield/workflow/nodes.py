"""The scan workflow's steps.

Each step takes the workflow state and returns a langgraph Command naming the
next step and the state it changes. The order is:

    route → (store page → package) | chrome-stats package | local package
          → manifest → analyzers → impact → privacy → governance → summary → cleanup

A step that cannot go on sends the scan to cleanup as failed, with a message
safe to show the user. The model-backed steps (impact, privacy, summary) never
fail a scan: their result is None instead. A model is only called for a store
scan (core/narration.py); for a private upload every call is refused.
"""

import logging
import os
from datetime import datetime
from typing import Any, Callable, Dict, Optional

from langgraph.graph import END
from langgraph.types import Command

# Called through their modules so the bundle harness can answer them from disk.
from extension_shield.core import store_download, store_page
from extension_shield.core.chrome_stats import ChromeStatsClient
from extension_shield.core.extension_analyzer import ExtensionAnalyzer
from extension_shield.core.impact_analyzer import ImpactAnalyzer
from extension_shield.core.manifest_reader import read_manifest
from extension_shield.core.narration import model_calls
from extension_shield.core.privacy_compliance_analyzer import PrivacyComplianceAnalyzer
from extension_shield.core.summary_generator import SummaryGenerator, decision_context
from extension_shield.utils.client_errors import (
    ANALYSIS_FAILED_MESSAGE,
    ARCHIVE_UNREADABLE_MESSAGE,
    DOWNLOAD_FAILED_MESSAGE,
    INVALID_INPUT_MESSAGE,
    RATE_LIMITED_MESSAGE,
    failure_message,
)
from extension_shield.utils.extension import (
    cleanup_downloaded_crx,
    extract_extension_crx,
    extract_extension_id_by_url,
    is_chrome_extension_id,
    is_chrome_extension_store_url,
    is_local_extension_crx_file,
    resolve_extension_root,
)
from extension_shield.workflow.node_types import (
    CHROMESTATS_DOWNLOADER_NODE,
    CLEANUP_NODE,
    EXTENSION_ANALYZER_NODE,
    EXTENSION_DOWNLOADER_NODE,
    EXTENSION_METADATA_NODE,
    GOVERNANCE_NODE,
    IMPACT_ANALYSIS_NODE,
    MANIFEST_PARSER_NODE,
    PRIVACY_COMPLIANCE_NODE,
)
from extension_shield.workflow.state import WorkflowState, WorkflowStatus

logger = logging.getLogger(__name__)

FAILED = WorkflowStatus.FAILED.value


def _required(state: WorkflowState, key: str, what: str) -> str:
    value = state.get(key)
    if not value:
        raise ValueError(f"No {what} provided in the workflow state.")
    return value


def _fail(exc: Exception, fallback_message: str, **update: Any) -> Command:
    """Send the scan to cleanup as failed."""
    return Command(
        goto=CLEANUP_NODE,
        update={**update, "status": FAILED, "error": failure_message(exc, fallback_message)},
    )


def _artifact_identity(path: Optional[str]) -> Optional[dict]:
    """Hash the package file while it is still on disk. Never fails a scan."""
    if not path:
        return None
    try:
        from extension_shield.utils.artifact_identity import identify_artifact

        identity = identify_artifact(path)
        return identity.to_dict() if identity else None
    except Exception:
        logger.warning("Artifact identity unavailable for %s", path, exc_info=True)
        return None


def _without_model(step: str, produce: Callable[[], Any]) -> Any:
    """Run a model-backed step; on any failure log it and return None."""
    try:
        return produce()
    except Exception as exc:
        from extension_shield.llm.clients.fallback import LLMFallbackError

        if isinstance(exc, LLMFallbackError):
            logger.warning("No model answered for %s; continuing without it: %s", step, exc)
        else:
            logger.warning("%s failed; continuing without it: %s", step, exc)
        return None


# --- input ------------------------------------------------------------------------


def extension_path_routing_node(state: WorkflowState) -> Command:
    """An extension id, a store URL or a local .crx/.zip; anything else is refused."""
    path = _required(state, "chrome_extension_path", "Chrome extension path")
    if is_chrome_extension_id(path):
        logger.info("Scanning extension id %s", path)
        return Command(goto=CHROMESTATS_DOWNLOADER_NODE)
    if is_chrome_extension_store_url(path):
        return Command(goto=EXTENSION_METADATA_NODE)
    if is_local_extension_crx_file(path):
        return Command(goto=EXTENSION_DOWNLOADER_NODE)
    return Command(goto=END, update={"status": FAILED, "error": INVALID_INPUT_MESSAGE})


def extension_metadata_node(state: WorkflowState) -> Command:
    """Read the store listing, plus chrome-stats.com's record when there is an id."""
    url = _required(state, "chrome_extension_path", "Chrome extension path")
    metadata = None
    try:
        logger.info("Reading the store listing for %s", url)
        metadata = store_page.read_listing(url)

        # The store page carries no extension_id; on store scans the workflow id
        # is the extension id, so the chrome-stats.com lookup below can run.
        if metadata is not None and not metadata.get("extension_id"):
            workflow_id = state.get("workflow_id")
            if workflow_id and is_chrome_extension_id(workflow_id):
                metadata["extension_id"] = workflow_id

        if metadata and metadata.get("extension_id"):
            try:
                record = ChromeStatsClient().details(metadata["extension_id"])
                if record:
                    metadata["chrome_stats"] = record
                else:
                    logger.warning("No chrome-stats.com record for %s", metadata["extension_id"])
            except Exception as exc:
                logger.warning("chrome-stats.com lookup failed: %s", exc)
    except Exception as exc:
        logger.exception("Reading the store listing failed: %s", exc)

    return Command(goto=EXTENSION_DOWNLOADER_NODE, update={"extension_metadata": metadata})


def chromestats_downloader_node(state: WorkflowState) -> Command:
    """Scan by bare extension id: the package comes from chrome-stats.com."""
    extension_id = _required(state, "chrome_extension_path", "Chrome extension ID").strip().lower()
    package = extension_dir = metadata = None
    try:
        saved, metadata = ChromeStatsClient().download(extension_id, file_format="ZIP")
        if not saved or not metadata:
            raise RuntimeError("Failed to download extension from chrome-stats.com")
        package = saved
        extension_dir = extract_extension_crx(package)
        if not extension_dir:
            raise RuntimeError("Failed to extract downloaded extension")
    except Exception as exc:
        logger.exception("chrome-stats.com download or unpacking failed")
        return _fail(
            exc,
            DOWNLOAD_FAILED_MESSAGE,
            extension_dir=extension_dir,
            downloaded_crx_path=package,
            extension_metadata=metadata if metadata else None,
        )

    return Command(
        goto=MANIFEST_PARSER_NODE,
        update={
            "extension_dir": extension_dir,
            "downloaded_crx_path": package,
            "artifact_identity": _artifact_identity(package),
            "extension_metadata": metadata,
        },
    )


def _try_chromestats_fallback(extension_id: str):
    """(file path, metadata) from chrome-stats.com when the store download fails, else (None, None)."""
    try:
        client = ChromeStatsClient()
        if not client.enabled:
            logger.warning("No fallback download: CHROMESTATS_API_KEY is not set")
            return None, None
        path, metadata = client.download(extension_id, file_format="ZIP")
        if path:
            logger.info("Fallback download saved %s", path)
        return path, metadata
    except Exception as exc:
        logger.warning("Fallback download failed: %s", exc)
        return None, None


def _with_fallback_metadata(existing: Optional[Dict], fallback: Optional[Dict]) -> Optional[Dict]:
    """Store-page metadata wins; chrome-stats.com metadata fills in or rides along."""
    if not fallback:
        return None
    if not existing:
        return fallback
    return {**existing, "chrome_stats": fallback}


def extension_downloader_node(state: WorkflowState) -> Command:
    """Unpack a local package, or download the store package (chrome-stats.com as fallback)."""
    path = _required(state, "chrome_extension_path", "Chrome extension path")
    package = extension_dir = None
    extra: Dict[str, Any] = {}
    try:
        if is_local_extension_crx_file(path):
            logger.info("Unpacking local package %s", path)
            extension_dir = extract_extension_crx(path)
            if not extension_dir:
                raise RuntimeError("Failed to extract extension file.")
        else:
            saved = store_download.download_from_store(path)
            if saved and "file_path" in saved:
                package = saved["file_path"]
                extension_dir = extract_extension_crx(package)
                if not extension_dir:
                    raise RuntimeError("Failed to extract extension file.")
            else:
                extension_id = extract_extension_id_by_url(path)
                if not extension_id:
                    raise RuntimeError("Extension download returned no file.")
                logger.warning("Store download failed for %s; trying chrome-stats.com", extension_id)
                package, fallback_metadata = _try_chromestats_fallback(extension_id)
                if not package:
                    raise RuntimeError("Extension download returned no file. All download sources failed.")
                extension_dir = extract_extension_crx(package)
                if not extension_dir:
                    raise RuntimeError("Failed to extract extension package.")
                merged = _with_fallback_metadata(state.get("extension_metadata"), fallback_metadata)
                if merged is not None:
                    extra["extension_metadata"] = merged
    except Exception as exc:
        logger.exception("Extension download or unpacking failed")
        return _fail(exc, DOWNLOAD_FAILED_MESSAGE, extension_dir=extension_dir, downloaded_crx_path=package)

    return Command(
        goto=MANIFEST_PARSER_NODE,
        update={
            "extension_dir": extension_dir,
            "downloaded_crx_path": package,
            "artifact_identity": _artifact_identity(package or path),
            **extra,
        },
    )


# --- analysis ---------------------------------------------------------------------


def manifest_parser_node(state: WorkflowState) -> Command:
    """Read manifest.json, from the folder that holds it when the package nests one."""
    extension_dir = _required(state, "extension_dir", "extension directory")
    extension_dir = resolve_extension_root(extension_dir) or extension_dir
    try:
        manifest = read_manifest(extension_dir)
        if not manifest:
            raise RuntimeError("Manifest parsing returned no data.")
    except Exception as exc:
        logger.exception("Reading the manifest failed")
        return _fail(exc, ARCHIVE_UNREADABLE_MESSAGE)
    return Command(goto=EXTENSION_ANALYZER_NODE, update={"manifest_data": manifest, "extension_dir": extension_dir})


def _is_rate_limit(exc: Exception) -> bool:
    text = str(exc)
    lowered = text.lower()
    return "429" in text or "rate_limit" in lowered or "rate limit" in lowered


def extension_analyzer_node(state: WorkflowState) -> Command:
    """Run the analyzers. A provider rate limit leaves empty results instead of failing."""
    extension_dir = _required(state, "extension_dir", "extension directory")
    manifest = state.get("manifest_data")
    metadata = state.get("extension_metadata")

    # The workflow id is the extension id on store scans; chrome-stats.com needs it.
    extension_id = state.get("extension_id") or state.get("workflow_id")
    if extension_id and is_chrome_extension_id(extension_id):
        metadata = dict(metadata or {})
        metadata.setdefault("extension_id", extension_id)

    try:
        with model_calls(state):
            results = ExtensionAnalyzer(
                extension_dir=extension_dir, manifest=manifest, metadata=metadata
            ).analyze()
    except Exception as exc:
        if not _is_rate_limit(exc):
            logger.exception("Extension analysis failed")
            return _fail(exc, ANALYSIS_FAILED_MESSAGE)
        logger.warning("Rate limited during analysis; continuing with empty results: %s", exc)
        results = {
            "permissions_analysis": None,
            "permissions_details": None,
            "sast_analysis": None,
            "webstore_analysis": None,
            "error": RATE_LIMITED_MESSAGE,
        }
    return Command(goto=IMPACT_ANALYSIS_NODE, update={"analysis_results": results})


def impact_analysis_node(state: WorkflowState) -> Command:
    """User-facing impact buckets from capabilities and scope."""
    results = state.get("analysis_results") or {}
    manifest = state.get("manifest_data") or {}
    if not manifest:
        logger.warning("No manifest; skipping impact and privacy")
        return Command(goto=GOVERNANCE_NODE, update={"analysis_results": results})

    extension_id = state.get("extension_id") or state.get("workflow_id")
    with model_calls(state):
        impact = _without_model(
            "Impact analysis",
            lambda: ImpactAnalyzer().generate(
                analysis_results=results, manifest=manifest, extension_id=extension_id
            ),
        )
    return Command(
        goto=PRIVACY_COMPLIANCE_NODE,
        update={"analysis_results": {**results, "impact_analysis": impact}, "impact_analysis": impact},
    )


def privacy_compliance_node(state: WorkflowState) -> Command:
    """Privacy and compliance snapshot for the report tiles."""
    results = state.get("analysis_results") or {}
    manifest = state.get("manifest_data") or {}
    if not manifest:
        logger.warning("No manifest; skipping privacy")
        return Command(goto=GOVERNANCE_NODE, update={"analysis_results": results})

    metadata = state.get("extension_metadata") or {}
    with model_calls(state):
        privacy = _without_model(
            "Privacy compliance",
            lambda: PrivacyComplianceAnalyzer().generate(
                analysis_results=results,
                manifest=manifest,
                extension_dir=state.get("extension_dir"),
                webstore_metadata=metadata or {},
            ),
        )
    return Command(
        goto=GOVERNANCE_NODE,
        update={"analysis_results": {**results, "privacy_compliance": privacy}, "privacy_compliance": privacy},
    )


def summary_generation_node(state: WorkflowState) -> Command:
    """Executive summary, written after governance from the served verdict and its reasons."""
    results = state.get("analysis_results")
    decision = decision_context(state.get("governance_bundle"), state.get("governance_verdict"))
    if not results or decision is None:
        logger.info("No analysis results or served verdict; no executive summary")
        return Command(goto=CLEANUP_NODE, update={"executive_summary": None})

    scan_id = state.get("workflow_id")
    with model_calls(state):
        summary = _without_model(
            "Summary generation",
            lambda: SummaryGenerator().generate(
                analysis_results=results,
                manifest=state.get("manifest_data"),
                metadata=state.get("extension_metadata"),
                scan_id=scan_id,
                extension_id=state.get("extension_id") or scan_id,
                decision=decision,
            ),
        )
    return Command(goto=CLEANUP_NODE, update={"executive_summary": summary})


# --- end --------------------------------------------------------------------------


def _list_files(extension_dir: str, known):
    """Relative paths of every unpacked file, for the file viewer; ``known`` if unreadable."""
    try:
        if not os.path.exists(extension_dir):
            return known
        files = [
            os.path.relpath(os.path.join(root, name), extension_dir)
            for root, _, names in os.walk(extension_dir)
            for name in names
        ]
        logger.info("Listed %d unpacked files", len(files))
        return files
    except Exception as exc:
        logger.warning("Could not list unpacked files: %s", exc)
        return known


def cleanup_node(state: WorkflowState) -> Command:
    """Delete a package the scan downloaded and finish the scan.

    The unpacked folder is kept so the report's file viewer can open it.
    A failed scan stays failed; anything else is completed.
    """
    extension_dir = state.get("extension_dir")
    files = state.get("extracted_files", [])
    if extension_dir and not files:
        files = _list_files(extension_dir, files)

    package = state.get("downloaded_crx_path")
    if package:
        try:
            cleanup_downloaded_crx(package)
        except Exception as exc:
            logger.warning("Could not delete downloaded package %s: %s", package, exc)

    status = state.get("status")
    return Command(
        goto=END,
        update={
            "status": status if status == FAILED else WorkflowStatus.COMPLETED.value,
            "end_time": datetime.now().isoformat(),
            "extracted_files": files,
        },
    )
