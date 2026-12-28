"""The scan workflow's steps.

Each step takes the workflow state and returns a Step naming the next step
and the state it changes (workflow/node_types.py). The order is:

    route → (store page → package) | chrome-stats package | local package
          → manifest → analyzers → privacy → listing lookup → governance
          → narration → cleanup

A step that cannot go on sends the scan to cleanup as failed, with a message
safe to show the user. The package step names the package's exact bytes before
anything opens it (core/intake.py); a package that cannot be named is not
scanned. The analyzer step leaves one record for each analyzer's
run in ``analyzer_runs``, whether the step worked or not; no later step reads
it. The listing lookup reads the store listing a second time for a store scan
whose store page could not be read, so the decision step reaches nothing
outside the scan. The privacy, listing lookup and narration steps never fail
a scan: their result is None instead. Only narration uses a model: after the
decision, for a store scan, from the decision alone (core/narration.py). For a
private upload every model call is refused.
"""

import logging
import os
from datetime import datetime
from typing import Any, Callable, Dict, Optional

# Called through their modules so the bundle harness can answer them from disk.
from extension_shield.core import analyzer_runs, intake, store_download, store_page
from extension_shield.core.chrome_stats import ChromeStatsClient
from extension_shield.core.extension_analyzer import ExtensionAnalyzer
from extension_shield.core.manifest_reader import read_manifest
from extension_shield.core.narration import UPLOAD_SCAN, narrate
from extension_shield.core.package_notes import package_notes
from extension_shield.core.privacy_compliance_analyzer import PrivacyComplianceAnalyzer
from extension_shield.governance import evidence_record
from extension_shield.governance.store_listing_extractor import StoreListingExtractor
from extension_shield.utils.client_errors import (
    ANALYSIS_FAILED_MESSAGE,
    ARCHIVE_UNREADABLE_MESSAGE,
    DOWNLOAD_FAILED_MESSAGE,
    INVALID_INPUT_MESSAGE,
    PACKAGE_TOO_LARGE_MESSAGE,
    RATE_LIMITED_MESSAGE,
    failure_message,
)
from extension_shield.utils.extension import (
    PackageTooLarge,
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
    END,
    EXTENSION_ANALYZER_NODE,
    EXTENSION_DOWNLOADER_NODE,
    EXTENSION_METADATA_NODE,
    GOVERNANCE_NODE,
    LISTING_LOOKUP_NODE,
    MANIFEST_PARSER_NODE,
    PRIVACY_COMPLIANCE_NODE,
    Step,
)
from extension_shield.workflow.state import WorkflowState, WorkflowStatus
from extension_shield.utils.log_safety import describe, kind

logger = logging.getLogger(__name__)

FAILED = WorkflowStatus.FAILED.value


def _required(state: WorkflowState, key: str, what: str) -> str:
    value = state.get(key)
    if not value:
        raise ValueError(f"No {what} provided in the workflow state.")
    return value


def _fail(exc: Exception, fallback_message: str, **update: Any) -> Step:
    """Send the scan to cleanup as failed."""
    # A package over the extraction limits was downloaded; it is too large to scan.
    message = (
        PACKAGE_TOO_LARGE_MESSAGE
        if isinstance(exc, PackageTooLarge)
        else failure_message(exc, fallback_message)
    )
    return Step(goto=CLEANUP_NODE, update={**update, "status": FAILED, "error": message})


def _artifact_identity(path: Optional[str], received: Optional[dict] = None) -> Optional[dict]:
    """Read the package's container and signature while it is on disk. Never fails a scan.

    What is read describes the bytes intake named. If the file is no longer
    those bytes, nothing is said about it.
    """
    if not path:
        return None
    try:
        from extension_shield.utils.artifact_identity import identify_artifact

        identity = identify_artifact(path)
        if identity and received and identity.file_sha256 != received.get("sha256"):
            logger.warning("The package changed after intake; its identity is not recorded")
            return None
        return identity.to_dict() if identity else None
    except Exception:
        logger.warning("Artifact identity unavailable", exc_info=True)
        return None


def _or_none(step: str, produce: Callable[[], Any]) -> Any:
    """Run a step that must not fail a scan; on any failure log it and return None."""
    try:
        return produce()
    except Exception as exc:
        logger.warning("%s failed; continuing without it: %s", step, describe(exc))
        return None


# --- input ------------------------------------------------------------------------


def extension_path_routing_node(state: WorkflowState) -> Step:
    """An extension id, a store URL or a local .crx/.zip; anything else is refused."""
    path = _required(state, "chrome_extension_path", "Chrome extension path")
    if is_chrome_extension_id(path):
        logger.info("Scanning a store extension id")
        return Step(goto=CHROMESTATS_DOWNLOADER_NODE)
    if is_chrome_extension_store_url(path):
        return Step(goto=EXTENSION_METADATA_NODE)
    if is_local_extension_crx_file(path):
        return Step(goto=EXTENSION_DOWNLOADER_NODE)
    return Step(goto=END, update={"status": FAILED, "error": INVALID_INPUT_MESSAGE})


def extension_metadata_node(state: WorkflowState) -> Step:
    """Read the store listing, plus chrome-stats.com's record when there is an id."""
    url = _required(state, "chrome_extension_path", "Chrome extension path")
    metadata = None
    try:
        logger.info("Reading the store listing")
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
                    logger.warning("No chrome-stats.com record for this extension")
            except Exception as exc:
                logger.warning("chrome-stats.com lookup failed: %s", describe(exc))
    except Exception as exc:
        logger.exception("Reading the store listing failed: %s", kind(exc))

    return Step(goto=EXTENSION_DOWNLOADER_NODE, update={"extension_metadata": metadata})


def chromestats_downloader_node(state: WorkflowState) -> Step:
    """Scan by bare extension id: the package comes from chrome-stats.com."""
    extension_id = _required(state, "chrome_extension_path", "Chrome extension ID").strip().lower()
    package = extension_dir = metadata = received = None
    try:
        saved, metadata = ChromeStatsClient().download(extension_id, file_format="ZIP")
        if not saved or not metadata:
            raise RuntimeError("Failed to download extension from chrome-stats.com")
        package = saved
        received = intake.claim(package, intake.MIRROR)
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
            intake=received,
            extension_metadata=metadata if metadata else None,
        )

    return Step(
        goto=MANIFEST_PARSER_NODE,
        update={
            "extension_dir": extension_dir,
            "downloaded_crx_path": package,
            "intake": received,
            "artifact_identity": _artifact_identity(package, received),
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
            logger.info("Fallback download saved the package")
        return path, metadata
    except Exception as exc:
        logger.warning("Fallback download failed: %s", describe(exc))
        return None, None


def _with_fallback_metadata(existing: Optional[Dict], fallback: Optional[Dict]) -> Optional[Dict]:
    """Store-page metadata wins; chrome-stats.com metadata fills in or rides along."""
    if not fallback:
        return None
    if not existing:
        return fallback
    return {**existing, "chrome_stats": fallback}


def extension_downloader_node(state: WorkflowState) -> Step:
    """Unpack a local package, or download the store package (chrome-stats.com as fallback)."""
    path = _required(state, "chrome_extension_path", "Chrome extension path")
    package = extension_dir = received = None
    extra: Dict[str, Any] = {}
    try:
        if is_local_extension_crx_file(path):
            logger.info("Unpacking a local package")
            uploaded = state.get("scan_source") == UPLOAD_SCAN
            received = intake.claim(path, intake.UPLOAD if uploaded else intake.LOCAL_FILE)
            extension_dir = extract_extension_crx(path)
            if not extension_dir:
                raise RuntimeError("Failed to extract extension file.")
        else:
            saved = store_download.download_from_store(path)
            if saved and "file_path" in saved:
                package = saved["file_path"]
                received = intake.claim(package, intake.STORE)
                extension_dir = extract_extension_crx(package)
                if not extension_dir:
                    raise RuntimeError("Failed to extract extension file.")
            else:
                extension_id = extract_extension_id_by_url(path)
                if not extension_id:
                    raise RuntimeError("Extension download returned no file.")
                logger.warning("Store download failed; trying chrome-stats.com")
                package, fallback_metadata = _try_chromestats_fallback(extension_id)
                if not package:
                    raise RuntimeError("Extension download returned no file. All download sources failed.")
                received = intake.claim(package, intake.MIRROR)
                extension_dir = extract_extension_crx(package)
                if not extension_dir:
                    raise RuntimeError("Failed to extract extension package.")
                merged = _with_fallback_metadata(state.get("extension_metadata"), fallback_metadata)
                if merged is not None:
                    extra["extension_metadata"] = merged
    except Exception as exc:
        logger.exception("Extension download or unpacking failed")
        return _fail(
            exc,
            DOWNLOAD_FAILED_MESSAGE,
            extension_dir=extension_dir,
            downloaded_crx_path=package,
            intake=received,
        )

    return Step(
        goto=MANIFEST_PARSER_NODE,
        update={
            "extension_dir": extension_dir,
            "downloaded_crx_path": package,
            "intake": received,
            "artifact_identity": _artifact_identity(package or path, received),
            **extra,
        },
    )


# --- analysis ---------------------------------------------------------------------


def manifest_parser_node(state: WorkflowState) -> Step:
    """Read manifest.json, from the folder that holds it when the package nests one.

    The notes about the package are taken here too. They never fail a scan.
    """
    extension_dir = _required(state, "extension_dir", "extension directory")
    extension_dir = resolve_extension_root(extension_dir) or extension_dir
    try:
        manifest = read_manifest(extension_dir)
        if not manifest:
            raise RuntimeError("Manifest parsing returned no data.")
    except Exception as exc:
        logger.exception("Reading the manifest failed")
        return _fail(exc, ARCHIVE_UNREADABLE_MESSAGE)
    notes = _or_none("Package notes", lambda: package_notes(extension_dir, manifest))
    return Step(
        goto=EXTENSION_ANALYZER_NODE,
        update={"manifest_data": manifest, "extension_dir": extension_dir, "package_notes": notes},
    )


def _is_rate_limit(exc: Exception) -> bool:
    text = str(exc)
    lowered = text.lower()
    return "429" in text or "rate_limit" in lowered or "rate limit" in lowered


def extension_analyzer_node(state: WorkflowState) -> Step:
    """Run the analyzers and keep one record for each analyzer's run.

    A provider rate limit leaves empty results instead of failing.
    """
    extension_dir = _required(state, "extension_dir", "extension directory")
    manifest = state.get("manifest_data")
    metadata = state.get("extension_metadata")

    # The workflow id is the extension id on store scans; chrome-stats.com needs it.
    extension_id = state.get("extension_id") or state.get("workflow_id")
    if extension_id and is_chrome_extension_id(extension_id):
        metadata = dict(metadata or {})
        metadata.setdefault("extension_id", extension_id)

    runner = None
    try:
        runner = ExtensionAnalyzer(
            extension_dir=extension_dir, manifest=manifest, metadata=metadata
        )
        results = runner.analyze()
        runs = analyzer_runs.one_per_analyzer(getattr(runner, "runs", None))
    except Exception as exc:
        # The step failed as a whole: an analyzer that left no record gets the step's failure.
        recorded = getattr(runner, "runs", None)
        if not _is_rate_limit(exc):
            logger.exception("Extension analysis failed")
            runs = analyzer_runs.one_per_analyzer(recorded, step_error="crash")
            return _fail(exc, ANALYSIS_FAILED_MESSAGE, analyzer_runs=runs)
        logger.warning("Rate limited during analysis; continuing with empty results: %s", describe(exc))
        runs = analyzer_runs.one_per_analyzer(recorded, step_error="limit")
        results = {
            "permissions_analysis": None,
            "permissions_details": None,
            "sast_analysis": None,
            "webstore_analysis": None,
            "error": RATE_LIMITED_MESSAGE,
        }
    return Step(
        goto=PRIVACY_COMPLIANCE_NODE,
        update={"analysis_results": results, "analyzer_runs": runs},
    )


def privacy_compliance_node(state: WorkflowState) -> Step:
    """Privacy and compliance snapshot for the report tiles."""
    results = state.get("analysis_results") or {}
    manifest = state.get("manifest_data") or {}
    if not manifest:
        logger.warning("No manifest; skipping privacy")
        return Step(goto=LISTING_LOOKUP_NODE, update={"analysis_results": results})

    metadata = state.get("extension_metadata") or {}
    privacy = _or_none(
        "Privacy compliance",
        lambda: PrivacyComplianceAnalyzer().generate(
            analysis_results=results,
            manifest=manifest,
            extension_dir=state.get("extension_dir"),
            webstore_metadata=metadata or {},
        ),
    )
    return Step(
        goto=LISTING_LOOKUP_NODE,
        update={"analysis_results": {**results, "privacy_compliance": privacy}, "privacy_compliance": privacy},
    )


# --- lookups ----------------------------------------------------------------------

STORE_PAGE = "https://chromewebstore"


def listing_lookup_node(state: WorkflowState) -> Step:
    """Read the store listing again for a store scan that has none, before the decision.

    The store page step reads the listing first. When that read failed and no
    other source gave the extension's details, this is the second attempt: the
    read the decision step made itself before it moved here (ADR 0007 §4.8).
    An upload, a local file and a bare extension id are never looked up. A page
    that cannot be read gives a listing marked failed, as before. The decision
    step reads the result; nothing stores or shows it.
    """
    path = state.get("chrome_extension_path")
    if not isinstance(path, str) or not path.startswith(STORE_PAGE):
        return Step(goto=GOVERNANCE_NODE)
    if state.get("extension_metadata"):
        return Step(goto=GOVERNANCE_NODE)
    listing = _or_none(
        "Store listing lookup",
        lambda: StoreListingExtractor().extract_from_url(path).model_dump(mode="json"),
    )
    return Step(goto=GOVERNANCE_NODE, update={"listing_lookup": listing})


def narration_node(state: WorkflowState) -> Step:
    """Report text a model writes about the decision, once the decision is made.

    Runs after governance and changes nothing it decided: the text is kept
    beside the results, in its own key. An upload gets none.
    """
    return Step(goto=CLEANUP_NODE, update={"narration": _or_none("Narration", lambda: narrate(state))})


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
        logger.warning("Could not list unpacked files: %s", describe(exc))
        return known


def sealed_record(state: WorkflowState, coordinator: str) -> Optional[Dict[str, Any]]:
    """The scan's evidence record, sealed at its end, naming ``coordinator`` as its writer.

    The decision part, with the bytes it is about and how each run ended,
    hashed. None when the scan failed or made no decision, or when the record
    cannot be sealed.
    """
    status = state.get("status")
    return _or_none(
        "Evidence record",
        lambda: evidence_record.sealed(
            None if status == FAILED else state.get("evidence_record"),
            coordinator=coordinator,
            intake=state.get("intake"),
            identity=state.get("artifact_identity"),
            runs=state.get("analyzer_runs") or analyzer_runs.not_reached(),
        ),
    )


def cleanup_node(state: WorkflowState, *, coordinator: str) -> Step:
    """Delete a package the scan downloaded and finish the scan.

    The unpacked folder is kept so the report's file viewer can open it.
    A failed scan stays failed; anything else is completed. A scan that ended
    before its analyzers were started says so, one record for each analyzer.
    The evidence record names ``coordinator``, the path that ran the scan.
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
            logger.warning("Could not delete the downloaded package: %s", describe(exc))

    status = state.get("status")
    runs = state.get("analyzer_runs") or analyzer_runs.not_reached()
    return Step(
        goto=END,
        update={
            "status": status if status == FAILED else WorkflowStatus.COMPLETED.value,
            "end_time": datetime.now().isoformat(),
            "extracted_files": files,
            "analyzer_runs": runs,
            "evidence_record": sealed_record(state, coordinator),
        },
    )


def cleanup_step(coordinator: str) -> Callable[[WorkflowState], Step]:
    """The cleanup step of a scan that ``coordinator`` runs (pipeline/steps.py)."""
    if coordinator not in evidence_record.COORDINATORS:
        raise ValueError("a scan is run by the langgraph or the typed coordinator")

    def cleanup(state: WorkflowState) -> Step:
        return cleanup_node(state, coordinator=coordinator)

    cleanup.__name__ = cleanup_node.__name__
    cleanup.__qualname__ = cleanup_node.__qualname__
    cleanup.__doc__ = cleanup_node.__doc__
    return cleanup
