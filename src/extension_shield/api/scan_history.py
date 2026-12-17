"""Append-only scan history and the current-report pointer.

`scan_results` keeps one row per extension id and replaces it on every scan. These
records sit beside it:

- `scan_artifacts`: one row per package file, by SHA-256.
- `scan_records`: one row per scan, never updated or replaced.
- `current_reports`: one row per subject naming the scan record now current.
- `allow_floor`: the lowest decision and coverage versions whose ALLOW may be
  current. It lives in the database and only rises, so an older build cannot bring
  back an approval that a newer build withdrew.

Reads still come from `scan_results`. Nothing here changes a verdict.
"""

from __future__ import annotations

import json
import logging
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple

from extension_shield.utils.artifact_identity import SIGNATURE_VERIFIED
from extension_shield.utils.json_encoder import safe_json_dumps

logger = logging.getLogger(__name__)

# ALLOWs decided below these versions are withdrawn. 2.2.0 is the first decision
# version based on independent evidence; the coverage version is the inventory an
# ALLOW must have been checked against.
ALLOW_FLOOR_DECISION_VERSION = "2.2.0"


def build_allow_floor() -> Tuple[str, int]:
    """The floor this build asks for. The stored floor is never lowered to it."""
    from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION

    return ALLOW_FLOOR_DECISION_VERSION, CODE_INVENTORY_VERSION


POINTER_ADVANCED = "advanced"
POINTER_KEPT_NEWER = "kept_newer"
POINTER_BELOW_ALLOW_FLOOR = "below_allow_floor"
POINTER_NOT_COMPLETED = "not_completed"

SQLITE_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS scan_artifacts (
        artifact_id TEXT PRIMARY KEY,
        file_sha256 TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        container TEXT NOT NULL,
        size_bytes INTEGER,
        key_id TEXT,
        signature TEXT NOT NULL,
        version TEXT,
        parent_artifact_id TEXT,
        first_seen_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_scan_artifacts_key ON scan_artifacts(key_id)",
    """
    CREATE TABLE IF NOT EXISTS scan_records (
        scan_id TEXT PRIMARY KEY,
        subject TEXT NOT NULL,
        extension_id TEXT NOT NULL,
        artifact_id TEXT,
        source TEXT,
        user_id TEXT,
        status TEXT,
        verdict TEXT,
        score INTEGER,
        scoring_version TEXT,
        decision_version TEXT,
        coverage_version INTEGER,
        started_at TEXT NOT NULL,
        finished_at TEXT NOT NULL,
        order_key TEXT NOT NULL,
        pointer_outcome TEXT NOT NULL,
        result TEXT NOT NULL,
        shadow TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_scan_records_subject ON scan_records(subject, order_key)",
    """
    CREATE TABLE IF NOT EXISTS current_reports (
        subject TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        order_key TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS allow_floor (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        decision_version TEXT NOT NULL,
        coverage_version INTEGER NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
)


def _utc_iso(value: Any = None) -> str:
    """A UTC timestamp that sorts as text."""
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and value:
        try:
            moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            moment = datetime.now(timezone.utc)
    else:
        moment = datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.astimezone()
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def version_tuple(value: Any) -> Tuple[int, ...]:
    """'2.2.4' -> (2, 2, 4). Anything unreadable sorts lowest."""
    if not isinstance(value, str):
        return ()
    parts = value.strip().split(".")
    if not parts or not all(re.fullmatch(r"\d+", part) for part in parts):
        return ()
    return tuple(int(part) for part in parts)


def order_key(started_at: str, scan_id: str) -> str:
    """Scans are ordered by when they started, then by id to break ties."""
    return f"{started_at}|{scan_id}"


def subject_for(result: Dict[str, Any], artifact: Optional[Dict[str, Any]]) -> str:
    """What a report is about.

    A store extension is its extension id. An upload is its owner plus its bytes,
    so two uploads never share a pointer and an upload never stands in for a store
    report. The bytes are the ones intake named; a scan stored before intake
    named them has the hash read with the package's identity.
    """
    if result.get("source") == "upload":
        owner = result.get("user_id") or "anonymous"
        received = result.get("intake") if isinstance(result.get("intake"), dict) else {}
        digest = (
            received.get("sha256")
            or (artifact or {}).get("file_sha256")
            or result.get("extension_id")
        )
        return f"upload:{owner}:{digest}"
    return f"cws:{result.get('extension_id')}"


def decision_fields(result: Dict[str, Any]) -> Dict[str, Any]:
    """The verdict and the versions that produced it, read from a scan result.

    `score` and `scoring_version` are no longer written: the verdict
    comes from the decision table, not a score. The keys stay, empty, so both
    writers keep their shape; the columns keep older rows as history.
    """
    bundle = result.get("governance_bundle")
    decision = bundle.get("decision") if isinstance(bundle, dict) else None
    decision = decision if isinstance(decision, dict) else {}
    scoring = result.get("scoring_v2") if isinstance(result.get("scoring_v2"), dict) else {}
    sast = result.get("sast_results") if isinstance(result.get("sast_results"), dict) else {}
    coverage = sast.get("coverage") if isinstance(sast.get("coverage"), dict) else {}
    coverage_version = coverage.get("inventory_version")
    return {
        "verdict": decision.get("final_verdict") or scoring.get("decision"),
        "score": None,
        "scoring_version": None,
        "decision_version": decision.get("decision_version"),
        "coverage_version": coverage_version if type(coverage_version) is int else None,
    }


def allow_meets_floor(
    decision_version: Any, coverage_version: Any, floor: Optional[Tuple[str, int]]
) -> bool:
    """Whether an ALLOW made with these versions may be current."""
    if floor is None:
        return True
    floor_decision, floor_coverage = floor
    if version_tuple(decision_version) < version_tuple(floor_decision):
        return False
    return type(coverage_version) is int and coverage_version >= floor_coverage


def _newer_version(candidate: Any, current: Any) -> bool:
    return version_tuple(candidate) > version_tuple(current)


def _manifest_version(result: Dict[str, Any]) -> Optional[str]:
    manifest = result.get("manifest")
    version = manifest.get("version") if isinstance(manifest, dict) else None
    return version if isinstance(version, str) and version else None


def scan_record_payload(
    result: Dict[str, Any],
    *,
    scan_id: str,
    started_at: Any,
    artifact: Optional[Dict[str, Any]] = None,
    shadow: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """One scan as the `record_scan` database function takes it."""
    started = _utc_iso(started_at)
    return {
        "scan_id": scan_id,
        "subject": subject_for(result, artifact),
        "extension_id": str(result.get("extension_id")),
        "artifact": artifact if artifact and artifact.get("artifact_id") else None,
        "artifact_version": _manifest_version(result),
        "source": result.get("source"),
        "user_id": result.get("user_id"),
        "status": result.get("status"),
        "started_at": started,
        "finished_at": _utc_iso(),
        "order_key": order_key(started, scan_id),
        "result": json.loads(safe_json_dumps(result)),
        "shadow": json.loads(safe_json_dumps(shadow)) if shadow else None,
        **decision_fields(result),
    }


def summarize_shadow(records: Any) -> Dict[str, Any]:
    """Verdict transitions from the live model to each practice model.

    `transitions[model]["NEEDS_REVIEW->ALLOW"]` counts scans the live model sent to
    review that the practice model would allow. `changes` lists each of them.
    """
    scans = 0
    transitions: Dict[str, Dict[str, int]] = {}
    changes = []
    for record in records:
        models = record.get("models") if isinstance(record, dict) else None
        if not isinstance(models, dict) or "current" not in models:
            continue
        scans += 1
        live = models["current"].get("verdict")
        for name, model in models.items():
            if name == "current":
                continue
            verdict = model.get("verdict")
            key = f"{live}->{verdict}"
            transitions.setdefault(name, {})
            transitions[name][key] = transitions[name].get(key, 0) + 1
            if verdict != live:
                changes.append(
                    {
                        "scan_id": record.get("scan_id"),
                        "subject": record.get("subject"),
                        "model": name,
                        "from": live,
                        "to": verdict,
                        "live_reasons": models["current"].get("reasons"),
                        "model_reasons": model.get("reasons"),
                    }
                )
    return {"scans": scans, "transitions": transitions, "changes": changes}


class SqliteScanHistory:
    """Scan history on SQLite. One instance per database file."""

    def __init__(self, db_path: str):
        self.db_path = db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return conn

    def init_schema(self) -> None:
        conn = self._connect()
        try:
            for statement in SQLITE_SCHEMA:
                conn.execute(statement)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(scan_records)")}
            if "shadow" not in columns:
                conn.execute("ALTER TABLE scan_records ADD COLUMN shadow TEXT")
        finally:
            conn.close()

    # -- allow floor ---------------------------------------------------------

    @staticmethod
    def _floor(conn: sqlite3.Connection) -> Optional[Tuple[str, int]]:
        row = conn.execute(
            "SELECT decision_version, coverage_version FROM allow_floor WHERE id = 1"
        ).fetchone()
        return (row["decision_version"], row["coverage_version"]) if row else None

    def get_allow_floor(self) -> Optional[Tuple[str, int]]:
        conn = self._connect()
        try:
            return self._floor(conn)
        finally:
            conn.close()

    def raise_allow_floor(self, decision_version: str, coverage_version: int) -> Tuple[str, int]:
        """Raise the floor to at least these versions. It never goes down."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            current = self._floor(conn)
            new_decision, new_coverage = decision_version, int(coverage_version)
            if current:
                if not _newer_version(new_decision, current[0]):
                    new_decision = current[0]
                new_coverage = max(new_coverage, current[1])
            if current != (new_decision, new_coverage):
                conn.execute(
                    """
                    INSERT INTO allow_floor (id, decision_version, coverage_version, updated_at)
                    VALUES (1, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        decision_version = excluded.decision_version,
                        coverage_version = excluded.coverage_version,
                        updated_at = excluded.updated_at
                    """,
                    (new_decision, new_coverage, _utc_iso()),
                )
            conn.execute("COMMIT")
            return new_decision, new_coverage
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    # -- artifacts -----------------------------------------------------------

    @staticmethod
    def _save_artifact(
        conn: sqlite3.Connection, artifact: Dict[str, Any], version: Optional[str], now: str
    ) -> None:
        artifact_id = artifact["artifact_id"]
        if conn.execute(
            "SELECT 1 FROM scan_artifacts WHERE artifact_id = ?", (artifact_id,)
        ).fetchone():
            return
        parent = None
        # A parent is the latest earlier version signed by the same key. Without a
        # verified signature the id is only a claim, so there is no link.
        if artifact.get("signature") == SIGNATURE_VERIFIED and artifact.get("key_id") and version:
            rows = conn.execute(
                """
                SELECT artifact_id, version FROM scan_artifacts
                WHERE key_id = ? AND signature = ? AND version IS NOT NULL
                """,
                (artifact["key_id"], SIGNATURE_VERIFIED),
            ).fetchall()
            earlier = [
                row
                for row in rows
                if version_tuple(row["version"])
                and version_tuple(row["version"]) < version_tuple(version)
            ]
            if earlier:
                parent = max(earlier, key=lambda row: version_tuple(row["version"]))[
                    "artifact_id"
                ]
        conn.execute(
            """
            INSERT INTO scan_artifacts (
                artifact_id, file_sha256, payload_sha256, container, size_bytes,
                key_id, signature, version, parent_artifact_id, first_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                artifact_id,
                artifact["file_sha256"],
                artifact["payload_sha256"],
                artifact["container"],
                artifact.get("size_bytes"),
                artifact.get("key_id"),
                artifact.get("signature") or "none",
                version,
                parent,
                now,
            ),
        )

    # -- records and pointer -------------------------------------------------

    def record_scan(
        self,
        result: Dict[str, Any],
        *,
        scan_id: str,
        started_at: Any,
        artifact: Optional[Dict[str, Any]] = None,
        shadow: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Append one scan and move the pointer if this scan should be current."""
        started = _utc_iso(started_at)
        finished = _utc_iso()
        fields = decision_fields(result)
        subject = subject_for(result, artifact)
        key = order_key(started, scan_id)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if artifact and artifact.get("artifact_id"):
                self._save_artifact(conn, artifact, _manifest_version(result), finished)

            current = conn.execute(
                "SELECT order_key FROM current_reports WHERE subject = ?", (subject,)
            ).fetchone()
            if result.get("status") != "completed":
                outcome = POINTER_NOT_COMPLETED
            elif fields["verdict"] == "ALLOW" and not allow_meets_floor(
                fields["decision_version"], fields["coverage_version"], self._floor(conn)
            ):
                outcome = POINTER_BELOW_ALLOW_FLOOR
            elif current and current["order_key"] >= key:
                outcome = POINTER_KEPT_NEWER
            else:
                outcome = POINTER_ADVANCED

            conn.execute(
                """
                INSERT INTO scan_records (
                    scan_id, subject, extension_id, artifact_id, source, user_id, status,
                    verdict, score, scoring_version, decision_version, coverage_version,
                    started_at, finished_at, order_key, pointer_outcome, result, shadow
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    subject,
                    str(result.get("extension_id")),
                    (artifact or {}).get("artifact_id"),
                    result.get("source"),
                    result.get("user_id"),
                    result.get("status"),
                    fields["verdict"],
                    fields["score"],
                    fields["scoring_version"],
                    fields["decision_version"],
                    fields["coverage_version"],
                    started,
                    finished,
                    key,
                    outcome,
                    safe_json_dumps(result),
                    safe_json_dumps(shadow) if shadow else None,
                ),
            )
            if outcome == POINTER_ADVANCED:
                conn.execute(
                    """
                    INSERT INTO current_reports (subject, scan_id, order_key, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(subject) DO UPDATE SET
                        scan_id = excluded.scan_id,
                        order_key = excluded.order_key,
                        updated_at = excluded.updated_at
                    WHERE excluded.order_key > current_reports.order_key
                    """,
                    (subject, scan_id, key, finished),
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()
        return {"scan_id": scan_id, "subject": subject, "pointer": outcome, **fields}

    def shadow_comparison(self) -> Dict[str, Any]:
        """How each practice model's verdict compares with the live one, over all scans."""
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT scan_id, subject, extension_id, shadow FROM scan_records
                WHERE shadow IS NOT NULL AND status = 'completed' ORDER BY order_key
                """
            ).fetchall()
        finally:
            conn.close()
        return summarize_shadow(
            {**json.loads(row["shadow"]), "scan_id": row["scan_id"], "subject": row["subject"]}
            for row in rows
        )

    def get_current_report(self, subject: str, *, with_result: bool = False) -> Optional[dict]:
        """The scan record the pointer names.

        `allow_valid` is False when the record is an ALLOW made below today's floor:
        the approval has since been withdrawn and must not be shown as current.
        """
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT r.* FROM current_reports c
                JOIN scan_records r ON r.scan_id = c.scan_id
                WHERE c.subject = ?
                """,
                (subject,),
            ).fetchone()
            if not row:
                return None
            record = dict(row)
            raw = record.pop("result")
            if with_result:
                record["result"] = json.loads(raw)
            record["allow_valid"] = record["verdict"] != "ALLOW" or allow_meets_floor(
                record["decision_version"], record["coverage_version"], self._floor(conn)
            )
            return record
        finally:
            conn.close()

    def list_scan_records(self, subject: str) -> list:
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT scan_id, subject, extension_id, artifact_id, status, verdict, score,
                       scoring_version, decision_version, coverage_version, started_at,
                       finished_at, pointer_outcome
                FROM scan_records WHERE subject = ? ORDER BY order_key
                """,
                (subject,),
            ).fetchall()
            return [dict(row) for row in rows]
        finally:
            conn.close()

    def get_artifact(self, artifact_id: str) -> Optional[dict]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM scan_artifacts WHERE artifact_id = ?", (artifact_id,)
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def pointer_mismatches(self) -> list:
        """Subjects whose current record's verdict disagrees with the `scan_results`
        row, or that have no such row. Scores are not compared: scan records stop
        storing one.

        Used during the comparison period, before any read moves to the pointer.
        """
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT r.subject, r.extension_id, r.scan_id, r.verdict,
                       s.summary AS legacy_summary, s.status AS legacy_status
                FROM current_reports c
                JOIN scan_records r ON r.scan_id = c.scan_id
                LEFT JOIN scan_results s ON s.extension_id = r.extension_id
                """
            ).fetchall()
        finally:
            conn.close()
        mismatches = []
        for row in rows:
            legacy_verdict = None
            try:
                summary = json.loads(row["legacy_summary"] or "{}")
                legacy = decision_fields(
                    {
                        "governance_bundle": summary.get("governance_bundle"),
                        "scoring_v2": summary.get("scoring_v2"),
                    }
                )
                legacy_verdict = legacy["verdict"]
            except (ValueError, AttributeError):
                pass
            if row["legacy_status"] is None:
                reason = "no scan_results row"
            elif legacy_verdict != row["verdict"]:
                reason = "verdict"
            else:
                continue
            mismatches.append(
                {
                    "subject": row["subject"],
                    "scan_id": row["scan_id"],
                    "reason": reason,
                    "pointer": {"verdict": row["verdict"]},
                    "legacy": {"verdict": legacy_verdict},
                }
            )
        return mismatches
