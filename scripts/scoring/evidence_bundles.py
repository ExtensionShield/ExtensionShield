"""Frozen evidence bundles and deterministic replay.

Phase 1 of the decision-table migration (ADR 0006, docs/scoring/decision-table-migration.md).
A bundle is everything one scan saw and decided, saved once so that decision
logic can be replayed against it many times without scanning again.

Commands, run from the repository root with ``src`` on the path:

    listings <out_dir> <extension_id>...
        Fetch the public Chrome Web Store page for each id, through the same
        fetcher production uses, and save the raw page. The only command that
        uses the network.

    capture <listings_dir> <out_dir> <package>...
        Scan each local package with the production workflow, as a store scan
        whose network answers come from the saved listing. Every other network
        call is refused and recorded. Writes one bundle per package and a
        MANIFEST.json with the hash of every file.

    replay <bundle_dir> [--report <file>]
        Re-decide every bundle from its saved evidence through the production
        scoring engine, rules engine, resolve() and practice models, and
        compare each result with what the bundle stored. Exit status 1 when any
        bundle disagrees or fails.

    verify <bundle_dir>
        Check every file against MANIFEST.json. A bundle set whose files changed
        after capture is not a frozen set.

    census <database or export>
        Count stored reports that hold enough saved evidence to be re-decided.
        Read-only; takes a SQLite database or a JSON-lines export of scan_results.

    table <bundle_dir> [--report <file>]
        Phase 2: replay every bundle, confirm the live decision is unchanged, and
        check the decision-table practice model against the phase 2 acceptance
        criteria (migration plan section 5). Exit status 1 when a criterion fails.

    serve <bundle_dir> [--report <file>]
        Phase 4: read every bundle the way the API serves a stored scan, as a
        list row and as a detail response, and check the phase 4 acceptance
        criteria. Exit status 1 when a criterion fails.

Bundles hold real extension data and are never committed (ADR 0003 section 3).
Nothing here changes how production scans or decides.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import gzip
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from unittest import mock

BUNDLE_FORMAT = 1
STORE_URL = "https://chromewebstore.google.com/detail/_/{}"
LISTING_FILE = "{}.html.gz"
LISTINGS_INDEX = "listings.json"
MANIFEST_FILE = "MANIFEST.json"

# Fields compared on replay. Each group is a statement the bundle makes about
# the scan; replay must reproduce every one of them exactly.
SCORE_FIELDS = (
    "security_score",
    "privacy_score",
    "governance_score",
    "overall_score",
    "overall_confidence",
    "insufficient_data",
    "coverage_review_reasons",
    "hard_gates_triggered",
    "gate_results",
)
DECISION_FIELDS = ("final_verdict", "final_authority", "final_reasons", "insufficient_data")
# Present on a decision the table made.
TABLE_FIELDS = ("deciding_row", "policy_version", "assessments")


# --- small helpers -----------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def canonical(value: Any) -> bytes:
    """One byte form per value, so equal decisions hash equally."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    ).encode()


def write_gz_json(path: Path, value: Any) -> None:
    # mtime=0 keeps the compressed bytes a function of the content alone.
    with open(path, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as handle:
        handle.write(json.dumps(value, sort_keys=True, indent=1, default=str).encode())


def read_gz_json(path: Path) -> Any:
    with gzip.open(path, "rb") as handle:
        return json.loads(handle.read())


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def extension_id_from_package(path: Path) -> Optional[str]:
    from extension_shield.utils.extension import is_chrome_extension_id

    stem = path.stem
    return stem if is_chrome_extension_id(stem) else None


def source_description() -> Dict[str, Any]:
    """The code and rule versions a capture or replay ran under."""
    import extension_shield
    from extension_shield.core.analyzers.code_inventory import INVENTORY_VERSION
    from extension_shield.core.analyzers.sast import BUNDLED_RULES_PATH
    from extension_shield.governance.decision_refresh import DECISION_VERSION
    from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION
    from extension_shield.scoring.engine import ScoringEngine
    from extension_shield.scoring.shadow import SHADOW_VERSION

    src = Path(extension_shield.__file__).resolve().parent.parent
    commit, src_tree, dirty = None, None, None

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(src.parent), *args], capture_output=True, text=True, check=True
        ).stdout.strip()

    with contextlib.suppress(Exception):
        commit = git("rev-parse", "HEAD")
        # The tree of src/ identifies the scanning code; commits that touch only
        # documentation or tooling leave it unchanged.
        src_tree = git("rev-parse", f"HEAD:{src.name}")
        dirty = bool(git("status", "--porcelain", "--", src.name))
    rulepacks = src / "extension_shield" / "governance" / "rulepacks"
    rulepack_hashes = {p.name: sha256_file(p) for p in sorted(rulepacks.glob("*.yaml"))}
    return {
        "src": str(src),
        "commit": commit,
        "src_tree": src_tree,
        "dirty": dirty,
        "scoring_version": ScoringEngine.VERSION,
        "decision_version": DECISION_VERSION,
        "inventory_version": INVENTORY_VERSION,
        "required_inventory_version": CODE_INVENTORY_VERSION,
        "shadow_version": SHADOW_VERSION,
        "semgrep_rules_sha256": sha256_file(Path(BUNDLED_RULES_PATH)),
        "rulepacks_sha256": rulepack_hashes,
        "python": platform.python_version(),
    }


def semgrep_version() -> Optional[str]:
    candidates = [Path(sys.executable).parent / "semgrep", shutil.which("semgrep")]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            with contextlib.suppress(Exception):
                return subprocess.run(
                    [str(candidate), "--version"],
                    capture_output=True,
                    text=True,
                    timeout=60,
                    check=False,
                ).stdout.strip()
    return None


# --- listings ----------------------------------------------------------------


def fetch_listings(
    out_dir: Path, extension_ids: Iterable[str], pause: float = 1.0
) -> Dict[str, Any]:
    """Save the public store page for each id, raw, with its hash and fetch time."""
    from extension_shield.core.extension_metadata import ExtensionMetadata
    from extension_shield.utils.extension import is_chrome_extension_id

    out_dir.mkdir(parents=True, exist_ok=True)
    index_path = out_dir / LISTINGS_INDEX
    index = json.loads(index_path.read_text()) if index_path.exists() else {}
    for extension_id in extension_ids:
        if not is_chrome_extension_id(extension_id):
            print(extension_id, "skipped: not an extension id", flush=True)
            continue
        url = STORE_URL.format(extension_id)
        fetched_at = now_iso()
        html = ExtensionMetadata(extension_url=url)._fetch_page()
        entry: Dict[str, Any] = {"url": url, "fetched_at": fetched_at}
        if html:
            data = html.encode("utf-8")
            name = LISTING_FILE.format(extension_id)
            with (
                open(out_dir / name, "wb") as raw,
                gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as handle,
            ):
                handle.write(data)
            parsed = ExtensionMetadata(extension_url=url)
            parsed._fetch_page = lambda page=html: page  # parse the saved page, no second request
            metadata = parsed.fetch_metadata() or {}
            entry.update(
                status="captured",
                file=name,
                html_sha256=sha256_bytes(data),
                # A page without a title is the store's answer for an item it no
                # longer lists. The page is kept and served as fetched.
                listed=bool(metadata.get("title")),
                title=metadata.get("title"),
                listed_version=metadata.get("version"),
            )
        else:
            entry.update(status="failed")
        index[extension_id] = entry
        print(extension_id, entry["status"], entry.get("listed_version"), flush=True)
        index_path.write_text(json.dumps(index, sort_keys=True, indent=1))
        time.sleep(pause)
    return index


def load_listing(
    listings_dir: Optional[Path], extension_id: Optional[str]
) -> Tuple[Optional[str], Dict[str, Any]]:
    """The saved page for an id and the record of how it was obtained."""
    if not listings_dir or not extension_id:
        return None, {"status": "not_attempted"}
    index_path = listings_dir / LISTINGS_INDEX
    index = json.loads(index_path.read_text()) if index_path.exists() else {}
    entry = dict(index.get(extension_id) or {"status": "not_attempted"})
    if entry.get("status") != "captured":
        return None, entry
    data = gzip.open(listings_dir / entry["file"], "rb").read()
    if sha256_bytes(data) != entry.get("html_sha256"):
        raise ValueError(f"saved listing for {extension_id} does not match its recorded hash")
    return data.decode("utf-8"), entry


# --- capture -----------------------------------------------------------------


class NetworkRefused(OSError):
    pass


@contextlib.contextmanager
def no_network(attempts: List[str]):
    """Refuse every connection and name lookup, and record what was asked for."""

    def refuse_connect(sock, address, *args, **kwargs):
        attempts.append(f"connect:{address}")
        raise NetworkRefused("network disabled for capture")

    def refuse_create(address, *args, **kwargs):
        attempts.append(f"connect:{address}")
        raise NetworkRefused("network disabled for capture")

    def refuse_lookup(host, *args, **kwargs):
        attempts.append(f"lookup:{host}")
        raise socket.gaierror("network disabled for capture")

    with (
        mock.patch.object(socket.socket, "connect", refuse_connect),
        mock.patch.object(socket, "create_connection", refuse_create),
        mock.patch.object(socket, "getaddrinfo", refuse_lookup),
    ):
        yield


@contextlib.contextmanager
def recorded_store(package: Path, listing_html: Optional[str], work_dir: Path):
    """Answer the store scan's two network reads from disk.

    The listing page comes from the saved snapshot (None when there is none,
    exactly as a failed fetch). The package download returns a copy of the
    local package, so the workflow's cleanup can delete it.
    """
    from extension_shield.core.chromestats_downloader import ChromeStatsDownloader
    from extension_shield.core.extension_downloader import ExtensionDownloader
    from extension_shield.core.extension_metadata import ExtensionMetadata

    def page(self):
        return listing_html

    def download(self, extension_url):
        target = work_dir / package.name
        shutil.copyfile(package, target)
        return {"file_path": str(target), "file_hash": sha256_file(target)}

    def no_details(self, extension_id):
        return None

    with (
        mock.patch.object(ExtensionMetadata, "_fetch_page", page),
        mock.patch.object(ExtensionDownloader, "download_extension", download),
        mock.patch.object(ChromeStatsDownloader, "_get_extension_details", no_details),
    ):
        yield


def initial_state(workflow_id: str, path: str) -> Dict[str, Any]:
    """The state the API passes to the workflow (api/main.py, run_analysis_workflow)."""
    return {
        "workflow_id": workflow_id,
        "chrome_extension_path": path,
        "extension_dir": None,
        "downloaded_crx_path": None,
        "artifact_identity": None,
        "shadow_decisions": None,
        "extension_metadata": None,
        "manifest_data": None,
        "analysis_results": None,
        "executive_summary": None,
        "extracted_files": None,
        "governance_bundle": None,
        "governance_verdict": None,
        "governance_report": None,
        "governance_error": None,
        "status": "pending",
        "start_time": None,
        "end_time": None,
        "error": None,
    }


def capture_package(graph, package: Path, listings_dir: Optional[Path]) -> Dict[str, Any]:
    extension_id = extension_id_from_package(package)
    listing_html, listing = load_listing(listings_dir, extension_id)
    attempts: List[str] = []
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="bundle-") as work:
        if extension_id:
            mode, path = "store", STORE_URL.format(extension_id)
        else:
            mode, path = "upload", str(package)
        with no_network(attempts), recorded_store(package, listing_html, Path(work)):
            final = graph.invoke(initial_state(extension_id or package.stem, path))
    bundle = final.get("governance_bundle")
    return {
        "bundle_format": BUNDLE_FORMAT,
        "package": {
            "file": package.name,
            "sha256": sha256_file(package),
            "size": package.stat().st_size,
        },
        "extension_id": extension_id,
        "scan_mode": mode,
        "captured_at": now_iso(),
        "seconds": round(time.time() - started, 1),
        "listing": listing,
        "network_attempts": sorted(set(attempts)),
        "workflow_status": final.get("status"),
        "workflow_error": final.get("error") or final.get("governance_error"),
        "manifest": final.get("manifest_data"),
        "artifact_identity": final.get("artifact_identity"),
        "extension_metadata": final.get("extension_metadata"),
        "analysis_results": final.get("analysis_results"),
        "governance_bundle": bundle,
        "shadow_decisions": final.get("shadow_decisions"),
    }


def capture(listings_dir: Optional[Path], out_dir: Path, packages: List[Path]) -> Dict[str, Any]:
    import logging

    from extension_shield.workflow.graph import build_graph

    for key, value in {
        "OPENAI_API_KEY": "",
        "VIRUSTOTAL_API_KEY": "",
        "CHROMESTATS_API_KEY": "",
        "SENTRY_DSN": "",
        "SEMGREP_SEND_METRICS": "off",
        "EXTSHIELD_MODE": "oss",
        "LLM_PROVIDER": "none",
    }.items():
        os.environ[key] = value
    logging.disable(logging.CRITICAL)

    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / MANIFEST_FILE
    manifest = (
        json.loads(manifest_path.read_text())
        if manifest_path.exists()
        else {
            "bundle_format": BUNDLE_FORMAT,
            "created_at": now_iso(),
            "source": source_description(),
            "semgrep": semgrep_version(),
            "listings": str(listings_dir) if listings_dir else None,
            "bundles": {},
        }
    )
    current = source_description()
    if current["dirty"]:
        raise SystemExit("src/ has uncommitted changes; capture only from committed code")
    if manifest["source"]["src_tree"] != current["src_tree"]:
        raise SystemExit(
            "this bundle set was captured from different scanning code; use a new folder"
        )

    graph = build_graph()
    for package in packages:
        name = package.name + ".json.gz"
        try:
            record = capture_package(graph, package, listings_dir)
        except Exception as exc:  # one broken package must not lose the rest
            record = {
                "bundle_format": BUNDLE_FORMAT,
                "package": {"file": package.name, "sha256": sha256_file(package)},
                "extension_id": extension_id_from_package(package),
                "captured_at": now_iso(),
                "workflow_error": f"{type(exc).__name__}: {exc}"[:500],
                "governance_bundle": None,
            }
        write_gz_json(out_dir / name, record)
        decision = (record.get("governance_bundle") or {}).get("decision") or {}
        manifest["bundles"][name] = {
            "sha256": sha256_file(out_dir / name),
            "package_sha256": record["package"]["sha256"],
            "extension_id": record.get("extension_id"),
            "listing": (record.get("listing") or {}).get("status"),
            "verdict": decision.get("final_verdict"),
        }
        manifest_path.write_text(json.dumps(manifest, sort_keys=True, indent=1))
        print(
            package.name,
            decision.get("final_verdict"),
            record.get("workflow_error") or "",
            flush=True,
        )
    return manifest


# --- replay ------------------------------------------------------------------


def _gate_dicts(gates) -> List[Dict[str, Any]]:
    return [
        {
            "gate_id": g.gate_id,
            "decision": g.decision,
            "triggered": g.triggered,
            "confidence": g.confidence,
            "reasons": g.reasons,
        }
        for g in gates
    ]


def _rule_rows(rule_results: Iterable[Dict[str, Any]]) -> List[Tuple]:
    return sorted(
        (r.get("rule_id"), r.get("verdict"), bool(r.get("advisory")), r.get("recommended_action"))
        for r in rule_results
    )


def replay_evidence(record: Dict[str, Any]) -> Dict[str, Any]:
    """Rebuild what governance_node had in hand when it decided, from the bundle alone.

    Rebuilds the signal pack, rescores it, re-runs the rules engine on the saved
    facts, signals, listing and context, then calls resolve() with the same
    arguments the workflow uses (workflow/governance_nodes.py). Returns the
    objects, for replay_record() and for policy comparison.
    """
    from extension_shield.governance.rules_engine import RulesEngine
    from extension_shield.governance.signal_pack import SignalPack
    from extension_shield.scoring.coverage import evaluate_coverage
    from extension_shield.scoring.decision import resolve as resolve_decision
    from extension_shield.scoring.engine import ScoringEngine
    from extension_shield.scoring.gates import HardGates

    bundle = record["governance_bundle"]
    saved_pack = bundle["signal_pack"]
    pack = SignalPack.model_validate(copy.deepcopy(saved_pack), strict=False)
    if pack.model_dump(mode="json") != saved_pack:
        raise ValueError("saved signal pack does not survive a round trip")

    manifest = record.get("manifest")
    gates = HardGates().evaluate_all(pack, manifest if manifest else None)
    coverage = evaluate_coverage(pack)
    engine = ScoringEngine()
    result = engine.calculate_scores(
        signal_pack=pack,
        manifest=manifest if manifest else None,
        user_count=pack.webstore_stats.installs,
        as_of=pack.created_at,
        gate_results=gates,
    )

    import extension_shield.workflow.governance_nodes as nodes

    rulepacks_dir = Path(nodes.__file__).parent.parent / "governance" / "rulepacks"
    rulepacks, load_errors = RulesEngine.load_rulepacks_with_report(str(rulepacks_dir))
    rules = RulesEngine(rulepacks, load_errors=load_errors).evaluate(
        scan_id=pack.scan_id,
        facts=bundle["facts"],
        signals=(bundle.get("signals") or {}).get("signals", []),
        store_listing=bundle["store_listing"],
        context=bundle["context"],
    )

    blocking = [g for g in gates if g.triggered and g.decision == "BLOCK"]
    warning = [g for g in gates if g.triggered and g.decision == "WARN"]
    block_reasons = [
        (r.recommended_action or r.explanation)
        for r in rules.rule_results
        if r.verdict == "BLOCK" and not getattr(r, "advisory", False)
    ]
    review_reasons = [
        (r.recommended_action or r.explanation)
        for r in rules.rule_results
        if r.verdict == "NEEDS_REVIEW" and not getattr(r, "advisory", False)
    ]
    decision = resolve_decision(
        extension_id=result.extension_id or "",
        overall_score=result.overall_score,
        security_score=result.security_score,
        privacy_score=result.privacy_score,
        governance_score=result.governance_score,
        blocking_gates=blocking,
        warning_gates=warning,
        overall_confidence=result.overall_confidence,
        insufficient_data=result.insufficient_data,
        extra_review_reasons=result.coverage_review_reasons,
        baseline_block_reasons=block_reasons,
        baseline_review_reasons=review_reasons,
    )
    return {
        "pack": pack,
        "result": result,
        "gates": gates,
        "coverage": coverage,
        "blocking": blocking,
        "warning": warning,
        "rules": rules,
        "block_reasons": block_reasons,
        "review_reasons": review_reasons,
        "decision": decision,
        "subject_id": (bundle.get("facts") or {}).get("artifact_hash"),
    }


def replay_record(
    record: Dict[str, Any], evidence: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Decide again from the saved evidence, along the path governance_node takes.

    Reads only the bundle. Returns the recomputed values, including the
    practice models. `evidence` is a replay_evidence() result for this record,
    when the caller already has one. `decision` is the live verdict, from the
    decision table while it decides; `weighted_decision` is always the
    weighted-score chain's.
    """
    from extension_shield.scoring import decision as authority
    from extension_shield.scoring import decision_table
    from extension_shield.scoring.coverage import worded_gaps
    from extension_shield.scoring.shadow import evaluate_shadow

    evidence = evidence or replay_evidence(record)
    result, gates, rules, weighted = (
        evidence["result"],
        evidence["gates"],
        evidence["rules"],
        evidence["decision"],
    )
    table_decides = authority.TABLE_DECIDES
    table = decision_table.evaluate(
        extension_id=result.extension_id or "",
        gate_results=gates,
        rule_results=rules.rule_results,
        sast_findings=evidence["pack"].sast.deduped_findings,
        subject_id=evidence["subject_id"],
        coverage_gaps=list(worded_gaps(evidence["coverage"], result.coverage_review_reasons)),
        analyzed=evidence["coverage"].analyzed,
    )
    summary = decision_table.summarize(*table)
    decision = table[0] if table_decides else weighted

    def fields(final) -> Dict[str, Any]:
        return {
            "final_verdict": final.verdict.value,
            "final_authority": final.authority,
            "final_reasons": final.reasons,
            "insufficient_data": final.insufficient_data,
        }

    shadow = evaluate_shadow(
        scoring_result=result,
        live_decision=decision,
        weighted_decision=weighted if table_decides else None,
        table_summary=summary,
        blocking_gates=evidence["blocking"],
        warning_gates=evidence["warning"],
        baseline_block_reasons=evidence["block_reasons"],
        baseline_review_reasons=evidence["review_reasons"],
        gate_results=gates,
        rule_results=rules.rule_results,
        sast_findings=evidence["pack"].sast.deduped_findings,
        subject_id=evidence["subject_id"],
    )
    return {
        "scoring": {
            "security_score": result.security_score,
            "privacy_score": result.privacy_score,
            "governance_score": result.governance_score,
            "overall_score": result.overall_score,
            "overall_confidence": result.overall_confidence,
            "insufficient_data": result.insufficient_data,
            "coverage_review_reasons": result.coverage_review_reasons,
            "hard_gates_triggered": result.hard_gates_triggered,
            "gate_results": _gate_dicts(gates),
        },
        "rules": _rule_rows(r.model_dump(mode="json") for r in rules.rule_results),
        "decision": {
            **fields(decision),
            **(decision_table.decision_fields(summary) if table_decides else {}),
        },
        "weighted_decision": fields(weighted),
        "shadow": shadow,
        # Not compared with the bundle: read by the phase 2 check.
        "evidence": {
            "gate_conditions": {g.gate_id: sorted(g.conditions) for g in gates if g.triggered},
        },
    }


def stored_view(record: Dict[str, Any]) -> Dict[str, Any]:
    """The same values, as the capture stored them."""
    bundle = record["governance_bundle"]
    scoring = bundle.get("scoring_v2") or {}
    decision = bundle.get("decision") or {}
    return {
        "scoring": {field: scoring.get(field) for field in SCORE_FIELDS},
        "rules": _rule_rows((bundle.get("rule_results") or {}).get("rule_results", [])),
        "decision": {
            field: decision.get(field)
            for field in DECISION_FIELDS + TABLE_FIELDS
            if field in DECISION_FIELDS or field in decision
        },
        "shadow": record.get("shadow_decisions"),
    }


def _normalise(value: Any) -> Any:
    """JSON round trip, so tuples and lists, and floats, compare as stored."""
    return json.loads(canonical(value))


def compare(stored: Dict[str, Any], replayed: Dict[str, Any]) -> List[str]:
    """Where a replay differs from what the bundle stored.

    A bundle captured while the weighted score decided is compared with the
    replayed weighted-score chain, whichever chain is live now: that chain must
    keep reproducing its own decisions until it is deleted. Whether the live
    verdict is still the stored one is a separate question (`replay`, `table`).
    """
    differences = []
    stored, replayed = _normalise(stored), _normalise(replayed)
    captured_weighted = "deciding_row" not in (stored.get("decision") or {})
    replayed_table = "deciding_row" in (replayed.get("decision") or {})
    for group in ("scoring", "rules", "decision", "shadow"):
        a, b = stored.get(group), replayed.get(group)
        if group == "decision" and captured_weighted and replayed_table:
            b = replayed.get("weighted_decision")
        if group == "shadow" and _shadow_versions_differ(a, b):
            # A newer practice-mode build: compare the models both versions have.
            a, b = a["models"], b["models"]
            pairs = {key: key for key in set(a) & set(b)}
            if captured_weighted and "weighted_score" in b and "weighted_score" not in a:
                pairs["current"] = "weighted_score"
            for key, other in sorted(pairs.items()):
                x, y = a[key], b[other]
                if key == "decision_table":
                    # Reasons were ids before the table decided; they are sentences now.
                    x, y = ({k: v for k, v in m.items() if k != "reasons"} for m in (x, y))
                if x != y:
                    differences.append(f"shadow.models.{key}")
            continue
        if isinstance(a, dict) and isinstance(b, dict):
            for key in sorted(set(a) | set(b)):
                if a.get(key) != b.get(key):
                    differences.append(f"{group}.{key}")
        elif a != b:
            differences.append(group)
    return differences


def _shadow_versions_differ(a: Any, b: Any) -> bool:
    return (
        isinstance(a, dict)
        and isinstance(b, dict)
        and a.get("shadow_version") != b.get("shadow_version")
        and isinstance(a.get("models"), dict)
        and isinstance(b.get("models"), dict)
    )


def replay(bundle_dir: Path, passes: int = 2) -> Dict[str, Any]:
    import logging

    logging.disable(logging.CRITICAL)
    attempts: List[str] = []
    files = sorted(p for p in bundle_dir.glob("*.json.gz"))
    rows = []
    started = time.time()
    with no_network(attempts):
        for path in files:
            record = read_gz_json(path)
            row: Dict[str, Any] = {"bundle": path.name, "extension_id": record.get("extension_id")}
            if not record.get("governance_bundle"):
                row.update(
                    status="not_replayable",
                    reason=record.get("workflow_error") or "no governance bundle",
                )
                rows.append(row)
                continue
            try:
                outputs = [replay_record(record) for _ in range(passes)]
            except Exception as exc:
                row.update(status="error", reason=f"{type(exc).__name__}: {exc}"[:300])
                rows.append(row)
                continue
            hashes = {sha256_bytes(canonical(_normalise(o))) for o in outputs}
            differences = compare(stored_view(record), outputs[0])
            verdict = outputs[0]["decision"]["final_verdict"]
            stored_verdict = (record["governance_bundle"].get("decision") or {}).get(
                "final_verdict"
            )
            if verdict != stored_verdict:
                differences.append("live verdict")
            row.update(
                status="match" if not differences and len(hashes) == 1 else "mismatch",
                verdict=verdict,
                stored_verdict=stored_verdict,
                live_authority=outputs[0]["decision"]["final_authority"],
                differences=differences,
                deterministic=len(hashes) == 1,
                replay_sha256=sorted(hashes)[0],
            )
            rows.append(row)
    elapsed = round(time.time() - started, 1)
    counts: Dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return {
        "bundle_dir": str(bundle_dir),
        "replayed_at": now_iso(),
        "source": source_description(),
        "passes": passes,
        "seconds": elapsed,
        "counts": counts,
        "network_attempts": sorted(set(attempts)),
        "bundles": rows,
    }


def verify(bundle_dir: Path) -> List[str]:
    manifest = json.loads((bundle_dir / MANIFEST_FILE).read_text())
    problems = []
    present = {p.name for p in bundle_dir.glob("*.json.gz")}
    for name, entry in manifest["bundles"].items():
        if name not in present:
            problems.append(f"missing {name}")
        elif sha256_file(bundle_dir / name) != entry["sha256"]:
            problems.append(f"changed {name}")
    problems.extend(f"unlisted {name}" for name in sorted(present - set(manifest["bundles"])))
    return problems


# --- phase 2: the decision table against the acceptance criteria --------------

# Live authorities that rest on organization policy, a rulepack block or a gate.
_RULE_OR_GATE_AUTHORITIES = {"org_block", "org_allow_exception", "baseline_governance", "hard_gate"}
# Conditions the table does not join on by design (ADR 0006 section 4 rule 2).
_UNPLACED = {"secret_sent_unplaced", "keys_sent_unplaced"}


def live_cause(replayed: Dict[str, Any]) -> str:
    """What decided the weighted-score verdict: rule_or_gate, coverage, threshold or
    low_confidence."""
    decision, scoring = replayed["weighted_decision"], replayed["scoring"]
    authority, verdict = decision["final_authority"], decision["final_verdict"]
    if authority in _RULE_OR_GATE_AUTHORITIES:
        return "rule_or_gate"
    if authority == "insufficient_data":
        return "coverage"
    if authority == "low_confidence":
        return "low_confidence"
    if authority == "score_threshold" and verdict == "NEEDS_REVIEW":
        warning_gates = [
            g for g in scoring["gate_results"] if g["triggered"] and g["decision"] == "WARN"
        ]
        review_rules = [r for r in replayed["rules"] if r[1] == "NEEDS_REVIEW" and not r[2]]
        if warning_gates or review_rules:
            return "rule_or_gate"
        if scoring["coverage_review_reasons"]:
            return "coverage"
    return "threshold"


def provenance_problems(model: Dict[str, Any]) -> List[str]:
    """Every finding observed; every derived finding from present inputs at the weakest basis."""
    from extension_shield.scoring.decision_table import BASES

    problems = []
    by_id = {f["id"]: f for f in model["findings"]}
    for finding in model["findings"]:
        if finding["observations"] < 1:
            problems.append(f"{finding['id']}: no observation")
        if finding["derived_from"]:
            inputs = [by_id.get(i) for i in finding["derived_from"]]
            if None in inputs:
                problems.append(f"{finding['id']}: an input is missing")
                continue
            behavioral = [f["basis"] for f in inputs if f["basis"] in BASES[1:]]
            weakest = min(behavioral, key=BASES.index) if behavioral else "declared"
            if finding["basis"] != weakest:
                problems.append(
                    f"{finding['id']}: basis {finding['basis']}, inputs allow {weakest}"
                )
    for assessment in model["assessments"]:
        for finding_id in assessment["deciding"]:
            if finding_id not in by_id:
                problems.append(f"{assessment['dimension']}: deciding {finding_id} not found")
    row = model["deciding_row"]
    if row in ("R3", "R4") and not any(
        a["deciding"]
        for a in model["assessments"]
        if a["level"] == ("violation" if row == "R3" else "concern")
    ):
        problems.append(f"{row} names no deciding finding")
    if row == "R5" and not any(a["missing"] for a in model["assessments"]):
        problems.append("R5 names no coverage gap")
    return problems


def table_check(bundle_dir: Path, passes: int = 2) -> Dict[str, Any]:
    """The phase 2 acceptance criteria on one frozen bundle set."""
    import logging

    logging.disable(logging.CRITICAL)
    attempts: List[str] = []
    rows = []
    started = time.time()
    with no_network(attempts):
        for path in sorted(bundle_dir.glob("*.json.gz")):
            record = read_gz_json(path)
            row: Dict[str, Any] = {"bundle": path.name, "extension_id": record.get("extension_id")}
            rows.append(row)
            if not record.get("governance_bundle"):
                row["status"] = "not_replayable"
                continue
            outputs = [replay_record(record) for _ in range(passes)]
            replayed = outputs[0]
            hashes = {sha256_bytes(canonical(_normalise(o))) for o in outputs}
            model = (replayed["shadow"] or {}).get("models", {}).get("decision_table")
            # "live" in this check is the weighted-score chain, the verdict the
            # bundle was captured under; the table is compared with it.
            live = replayed["weighted_decision"]["final_verdict"]
            row.update(
                status="checked",
                live_unchanged=not compare(stored_view(record), replayed),
                deterministic=len(hashes) == 1,
                live=live,
                live_authority=replayed["weighted_decision"]["final_authority"],
                cause=live_cause(replayed),
                subject=(record["governance_bundle"].get("facts") or {}).get("artifact_hash"),
            )
            if model is None:
                row.update(status="no_table")
                continue
            level = {"R3": "violation", "R4": "concern"}.get(model["deciding_row"])
            deciding = sorted(
                {i for a in model["assessments"] if a["level"] == level for i in a["deciding"]}
            )
            granted = {f["id"]: f["grant"] for f in model["findings"]}
            conditions = replayed["evidence"]["gate_conditions"]
            unplaced = sorted(c for cs in conditions.values() for c in cs if c in _UNPLACED)
            row.update(
                table=model["verdict"],
                row=model["deciding_row"],
                policy_version=model["policy_version"],
                assessments={a["dimension"]: a["level"] for a in model["assessments"]},
                deciding=deciding,
                # Rests on a grant: no deciding finding reaches the row without one.
                rests_on_grant=bool(deciding) and all(granted[i] for i in deciding),
                provenance=provenance_problems(model),
                unplaced_pairs=unplaced,
            )
            if model["verdict"] == live:
                row["outcome"] = "same"
            elif row["cause"] in ("threshold", "low_confidence"):
                row["outcome"] = f"differs, live decided by {row['cause']}"
            elif unplaced and live == "BLOCK":
                row["outcome"] = "differs by design: read and send never placed together"
            else:
                row["outcome"] = "differs where it must not"
    checked = [r for r in rows if r.get("table")]
    criteria = {
        "1_live_unchanged": all(r["live_unchanged"] and r["deterministic"] for r in checked),
        "2_same_where_rule_gate_or_coverage_decided": all(
            r["outcome"] != "differs where it must not" for r in checked
        ),
        "3_every_other_difference_listed": all(
            r["outcome"] == "same" or r["outcome"].startswith("differs") for r in checked
        ),
        "4_no_block_becomes_allow": not [
            r for r in checked if r["live"] == "BLOCK" and r["table"] == "ALLOW"
        ],
        "6_attributable_with_provenance": not [r for r in checked if r["provenance"]],
        "no_network": not attempts,
        "every_replayable_bundle_checked": all(
            r["status"] in ("checked", "not_replayable") for r in rows
        ),
    }
    transitions: Dict[str, int] = {}
    for r in checked:
        key = f"{r['live']}->{r['table']}"
        transitions[key] = transitions.get(key, 0) + 1
    rows_used: Dict[str, int] = {}
    for r in checked:
        rows_used[r["row"]] = rows_used.get(r["row"], 0) + 1
    decided = [r for r in checked if r["table"] != "ALLOW"]
    return {
        "bundle_dir": str(bundle_dir),
        "checked_at": now_iso(),
        "source": source_description(),
        "seconds": round(time.time() - started, 1),
        "criteria": criteria,
        "counts": {
            "bundles": len(rows),
            "checked": len(checked),
            "not_replayable": sum(r["status"] == "not_replayable" for r in rows),
            "same": sum(r["outcome"] == "same" for r in checked),
            "transitions": transitions,
            "deciding_rows": rows_used,
            "resting_on_grants": sum(r["rests_on_grant"] for r in decided),
            "unplaced_pairs": sum(bool(r["unplaced_pairs"]) for r in checked),
            "blocks_and_reviews": len(decided),
        },
        "differences": [r for r in checked if r["outcome"] != "same"],
        "network_attempts": sorted(set(attempts)),
        "bundles": rows,
    }


# --- phase 4: what the API serves for a stored scan ---------------------------


def serve_check(bundle_dir: Path) -> Dict[str, Any]:
    """The phase 4 acceptance criteria on one frozen bundle set.

    Each bundle is read as the API reads a stored scan: once as a list row and
    once as a detail response. The verdict must be the stored one both ways,
    the two must differ only by the decision table's record, and that record
    must be what the decision table decides on the same evidence.
    """
    import logging

    from extension_shield.api.payload_helpers import refresh_governance_decision
    from extension_shield.scoring import decision as authority
    from extension_shield.scoring.decision_table import stored_record

    logging.disable(logging.CRITICAL)
    attempts: List[str] = []
    rows = []
    started = time.time()
    with no_network(attempts):
        for path in sorted(bundle_dir.glob("*.json.gz")):
            record = read_gz_json(path)
            row: Dict[str, Any] = {"bundle": path.name, "extension_id": record.get("extension_id")}
            rows.append(row)
            bundle = record.get("governance_bundle")
            if not bundle:
                row["status"] = "not_replayable"
                continue
            stored = {
                "extension_id": record.get("extension_id"),
                "status": "completed",
                "manifest": record.get("manifest"),
                # A stored copy of the record must never be the one served.
                "governance_bundle": {**bundle, "decision_table": {"authoritative": True}},
                "scoring_v2": bundle.get("scoring_v2"),
            }
            listed, detailed = copy.deepcopy(stored), copy.deepcopy(stored)
            refresh_governance_decision(listed)
            refresh_governance_decision(detailed, detail=True)
            served = detailed.pop("decision_table", None)
            decision = detailed["governance_bundle"]["decision"]
            expected = replay_record(record)["shadow"]["models"].get("decision_table")
            table_decides = authority.TABLE_DECIDES
            # The verdict a client sees is the stored one. While the weighted score
            # decides, so are its authority and reasons; once the table decides,
            # they are the table's, with its row, policy and assessments.
            same_as = (
                {
                    "final_verdict": expected["verdict"],
                    "final_authority": expected["authority"],
                    **{field: expected[field] for field in TABLE_FIELDS},
                }
                if table_decides and expected
                else {field: bundle["decision"].get(field) for field in DECISION_FIELDS}
            )
            row.update(
                status="checked",
                verdict_unchanged=decision.get("final_verdict")
                == bundle["decision"].get("final_verdict")
                and all(
                    _normalise(decision.get(field)) == _normalise(value)
                    for field, value in same_as.items()
                )
                # The practice record keeps the first four reasons.
                and (
                    not (table_decides and expected)
                    or list(decision.get("final_reasons") or [])[:4] == expected["reasons"]
                )
                and "replay_status" not in decision,
                list_has_no_record="decision_table" not in json.dumps(listed, default=str),
                detail_adds_only_the_record=_normalise(detailed) == _normalise(listed),
                record_is_the_table_decision=expected is not None
                and _normalise(served)
                == _normalise(stored_record(expected, authoritative=table_decides)),
                served_bundle_has_no_record="decision_table" not in detailed["governance_bundle"],
            )
    checked = [r for r in rows if r["status"] == "checked"]
    names = (
        "verdict_unchanged",
        "list_has_no_record",
        "detail_adds_only_the_record",
        "record_is_the_table_decision",
        "served_bundle_has_no_record",
    )
    criteria = {name: all(r[name] for r in checked) for name in names}
    criteria["no_network"] = not attempts
    return {
        "bundle_dir": str(bundle_dir),
        "checked_at": now_iso(),
        "source": source_description(),
        "seconds": round(time.time() - started, 1),
        "criteria": criteria,
        "counts": {
            "bundles": len(rows),
            "checked": len(checked),
            "not_replayable": len(rows) - len(checked),
        },
        "failures": [r for r in checked if not all(r[name] for name in names)],
        "network_attempts": sorted(set(attempts)),
    }


# --- census of stored reports ----------------------------------------------

REQUIRED_INPUTS = ("signal_pack", "facts", "signals", "store_listing", "context", "rule_results")


def _stored_rows(source: Path) -> Iterable[Tuple[str, Any, Any]]:
    """(extension_id, summary, manifest) from a SQLite database or a JSON-lines export.

    A JSON-lines export has one object per line with the `scan_results` columns
    `extension_id`, `summary` and `manifest`, as text or as objects.
    """
    if source.suffix in (".jsonl", ".ndjson"):
        with open(source) as handle:
            for line in handle:
                if line.strip():
                    row = json.loads(line)
                    yield row.get("extension_id"), row.get("summary"), row.get("manifest")
        return
    import sqlite3

    connection = sqlite3.connect(f"file:{source}?mode=ro", uri=True)
    try:
        for row in connection.execute("SELECT extension_id, summary, manifest FROM scan_results"):
            yield row
    finally:
        connection.close()


def census(source: Path) -> Dict[str, Any]:
    """How many stored reports hold enough to be re-decided from saved evidence.

    Read-only. A row is re-derivable when its saved bundle has every input the
    replay reads and the replay runs. Verdict agreement is reported apart, by the
    decision version the row was stored under: code has changed since older rows
    were decided, so disagreement there is expected and is not a replay failure.
    """
    import logging

    logging.disable(logging.CRITICAL)

    def parsed(value):
        if isinstance(value, str):
            with contextlib.suppress(ValueError):
                return json.loads(value)
            return None
        return value

    totals: Dict[str, int] = {"rows": 0, "with_bundle": 0, "with_inputs": 0, "replayed": 0}
    by_version: Dict[str, Dict[str, int]] = {}
    missing: Dict[str, int] = {}
    errors: Dict[str, int] = {}
    attempts: List[str] = []
    with no_network(attempts):
        for extension_id, summary, manifest in _stored_rows(source):
            totals["rows"] += 1
            bundle = (parsed(summary) or {}).get("governance_bundle")
            if not isinstance(bundle, dict):
                continue
            totals["with_bundle"] += 1
            absent = [key for key in REQUIRED_INPUTS if not bundle.get(key)]
            manifest = parsed(manifest)
            if not isinstance(manifest, dict):
                absent.append("manifest")
            for key in absent:
                missing[key] = missing.get(key, 0) + 1
            if absent:
                continue
            totals["with_inputs"] += 1
            stored = bundle.get("decision") or {}
            version = str(stored.get("decision_version"))
            bucket = by_version.setdefault(version, {"rows": 0, "replayed": 0, "same_verdict": 0})
            bucket["rows"] += 1
            try:
                result = replay_record({"governance_bundle": bundle, "manifest": manifest})
            except Exception as exc:
                reason = f"{type(exc).__name__}: {exc}".splitlines()[0][:120]
                errors[reason] = errors.get(reason, 0) + 1
                continue
            totals["replayed"] += 1
            bucket["replayed"] += 1
            if result["decision"]["final_verdict"] == stored.get("final_verdict"):
                bucket["same_verdict"] += 1
    return {
        "source": str(source),
        "counted_at": now_iso(),
        "totals": totals,
        "missing_inputs": missing,
        "replay_errors": errors,
        "by_decision_version": by_version,
        "network_attempts": sorted(set(attempts)),
    }


# --- command line ------------------------------------------------------------


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("listings")
    p.add_argument("out_dir", type=Path)
    p.add_argument("extension_ids", nargs="+")

    p = sub.add_parser("capture")
    p.add_argument("listings_dir", type=Path)
    p.add_argument("out_dir", type=Path)
    p.add_argument("packages", nargs="+", type=Path)

    p = sub.add_parser("replay")
    p.add_argument("bundle_dir", type=Path)
    p.add_argument("--report", type=Path)
    p.add_argument("--passes", type=int, default=2)

    p = sub.add_parser("verify")
    p.add_argument("bundle_dir", type=Path)

    p = sub.add_parser("census")
    p.add_argument("source", type=Path, help="SQLite database or JSON-lines export of scan_results")

    for name in ("table", "serve"):
        p = sub.add_parser(name)
        p.add_argument("bundle_dir", type=Path)
        p.add_argument("--report", type=Path)

    args = parser.parse_args(argv)
    if args.command == "listings":
        fetch_listings(args.out_dir, args.extension_ids)
        return 0
    if args.command == "capture":
        capture(args.listings_dir, args.out_dir, args.packages)
        return 0
    if args.command == "replay":
        report = replay(args.bundle_dir, passes=args.passes)
        text = json.dumps(report, indent=1, default=str)
        if args.report:
            args.report.write_text(text)
        print(json.dumps({k: report[k] for k in ("counts", "seconds", "network_attempts")}))
        return 1 if report["counts"].get("mismatch") or report["counts"].get("error") else 0
    if args.command in ("table", "serve"):
        report = (table_check if args.command == "table" else serve_check)(args.bundle_dir)
        if args.report:
            args.report.write_text(json.dumps(report, indent=1, default=str))
        print(json.dumps({k: report[k] for k in ("criteria", "counts", "seconds")}, indent=1))
        return 0 if all(report["criteria"].values()) else 1
    if args.command == "census":
        print(json.dumps(census(args.source), indent=1))
        return 0
    if args.command == "verify":
        problems = verify(args.bundle_dir)
        for problem in problems:
            print(problem)
        return 1 if problems else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
