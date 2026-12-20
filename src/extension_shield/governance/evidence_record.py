"""The evidence record of one scan (version 1).

One document that holds what a verdict rests on, written beside the stored
bundle and never read to decide:

* the subject: the package's exact bytes and how they were received;
* the runs: how each analyzer's run ended;
* the inputs the decision table read, and the observations, findings and
  assessments it derived from them;
* the decision, with its deciding row;
* the pins: a hash or version of every input that can move a verdict.

The record carries two hashes over its canonical JSON form (RFC 8785). The
content hash leaves out what differs between two scans of the same bytes: the
scan's id and time, and how long each run took. The record hash covers
everything.

``decided`` writes the decision part where the decision is made. ``sealed``
adds the subject, the runs and the path that ran the scan at its end. ``read`` presents a stored
scan as a record, an older one as version 0 with "not recorded" where the old
format holds nothing. ``replay`` decides again from a record alone.

docs/scoring/evidence-record-v1.md describes the format.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, Iterable, List, Optional, Tuple

from extension_shield.scoring import decision_table

RECORD_KIND = "extensionshield.evidence_record"
RECORD_VERSION = "1.1"
NOT_RECORDED = "not recorded"

# The path that wrote a record, in ``scan.coordinator`` from version 1.1 (ADR 0007
# §4.7): the LangGraph workflow or the typed coordinator.
LANGGRAPH = "langgraph"
TYPED = "typed"
COORDINATORS = (LANGGRAPH, TYPED)

# Every field name the format defines (docs/scoring/evidence-record-v1.md). A
# key inside a record that is not one of these is data: a rule pack's or a
# config file's name, a gate condition's code, a code tree's name.
FIELD_NAMES = frozenset(
    {
        # the record
        "record_kind",
        "record_version",
        "scan",
        "subject",
        "runs",
        "inputs",
        "observations",
        "findings",
        "decision",
        "pins",
        "checks",
        "hashes",
        # scan
        "scan_id",
        "extension_id",
        "as_of",
        "coordinator",
        # subject
        "id",
        "sha256",
        "size_bytes",
        "acquisition",
        "container",
        "source",
        "host",
        "hashed",
        "type",
        "signature",
        "key_id",
        "payload_sha256",
        # a run
        "analyzer_id",
        "result_key",
        "method",
        "outcome",
        "reason",
        "error",
        "scope",
        "duration_ms",
        "soft_deadline_ms",
        "late",
        # inputs
        "subject_id",
        "gates",
        "rules",
        "code_matches",
        "coverage",
        "org_policy",
        "gate_id",
        "triggered",
        "reasons",
        "conditions",
        "rule_id",
        "rulepack",
        "verdict",
        "advisory",
        "has_evidence",
        "finding",
        "recommended_action",
        "explanation",
        "matched",
        "check_id",
        "file_path",
        "line_number",
        "severity",
        "gaps",
        "analyzed",
        "basis",
        "allow_ids",
        "block_ids",
        # observations and findings
        "kind",
        "item",
        "locator",
        "claim",
        "dimension",
        "impact",
        "level",
        "grant",
        "qualifiers",
        "derived_from",
        "derivation_rule",
        # the decision and its assessments
        "authority",
        "deciding_row",
        "policy_version",
        "decision_version",
        "insufficient_data",
        "assessments",
        "deciding",
        "missing",
        # pins
        "policy",
        "rulepacks",
        "bundled_rules_sha256",
        "config",
        "code",
        "versions",
        "version",
        "file_sha256",
        "scoring",
        "inventory",
        "inventory_required",
        "semgrep",
        # checks
        "verdict_replay",
        "independent_derivation",
        "analyzer_rerun",
        # hashes
        "algorithm",
        "canonical_form",
        "content",
        "record",
    }
)

# What a record can be used to check.
SUPPORTED = "supported"
CHECKS_V1 = {
    # Decide again from the stored inputs with the pinned policy.
    "verdict_replay": SUPPORTED,
    # Derive the verdict with other code from the inputs and the policy document.
    # Gate conditions are inputs here; whether a gate should have fired is not derived.
    "independent_derivation": SUPPORTED,
    # Run the analyzers again on the package. The record holds no bytes, so they
    # come from elsewhere; the subject's hash says whether they are the same.
    "analyzer_rerun": "needs the package bytes, which are not kept with the record",
}
CHECKS_V0 = {
    "verdict_replay": "needs the scanner to evaluate the gates again from the stored bundle",
    "independent_derivation": "not supported: the gate conditions are not recorded",
    "analyzer_rerun": CHECKS_V1["analyzer_rerun"],
}

_PACKAGE = Path(__file__).resolve().parent.parent
# The data file of the policy the code decides with. Earlier documents stay beside
# it, unchanged, so a record pinned to one can still be replayed with it.
POLICY_FILE = _PACKAGE / "scoring" / "policy" / f"policy-{decision_table.POLICY['version']}.json"
RULEPACKS_DIR = _PACKAGE / "governance" / "rulepacks"
CONFIG_DIR = _PACKAGE / "config"
BUNDLED_RULES = CONFIG_DIR / "custom_semgrep_rules.yaml"
# The scanner as deployed, and inside it the code that turns evidence into a verdict.
CODE_TREES = {
    "build": _PACKAGE,
    "scoring": _PACKAGE / "scoring",
    "governance": _PACKAGE / "governance",
}
_CODE_SUFFIXES = (".py", ".yaml", ".yml", ".json")

_SAFE_INTEGER = 2**53 - 1


class RecordRefused(ValueError):
    """The document is not an evidence record this code can read."""


def writer_enabled() -> bool:
    """Whether scans write the record. ``EVIDENCE_RECORD=off`` turns the writer off."""
    return os.environ.get("EVIDENCE_RECORD", "on").strip().lower() not in ("off", "0", "false")


# --- canonical form and hashes ------------------------------------------------------


def _canonical_number(value: Any) -> str:
    """A whole number as digits. Readers disagree on any other number, so it is refused."""
    whole = isinstance(value, int) or value.is_integer()
    if not whole or abs(value) > _SAFE_INTEGER:
        raise ValueError("a number that is not a whole number every JSON reader keeps exact")
    return str(int(value))


def _canonical_text(value: Any) -> str:
    if value is None or value is True or value is False:
        return {None: "null", True: "true", False: "false"}[value]
    if isinstance(value, (int, float)):
        return _canonical_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_canonical_text(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("an object key that is not a string")
        # RFC 8785 orders keys by their UTF-16 code units.
        members = sorted(value.items(), key=lambda member: member[0].encode("utf-16-be"))
        return (
            "{" + ",".join(f"{_canonical_text(k)}:{_canonical_text(v)}" for k, v in members) + "}"
        )
    raise TypeError(f"a {type(value).__name__} has no canonical JSON form")


def canonical(value: Any) -> bytes:
    """The RFC 8785 form of ``value``. Fractional numbers are refused, not rounded."""
    return _canonical_text(value).encode("utf-8")


def digest(value: Any) -> str:
    """SHA-256 of the canonical form."""
    return hashlib.sha256(canonical(value)).hexdigest()


def file_sha256(path: Path) -> str:
    """SHA-256 of a file's bytes."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tree_sha256(folder: Path) -> str:
    """One hash for the code and data files under ``folder``.

    SHA-256 over one line for each file, ``<path>\\0<sha256 of the file>\\n``,
    the paths relative to the folder with ``/`` between names and in code point
    order. Only the pinned kinds of file count; compiled caches do not.
    """
    folder = Path(folder)
    files = {}
    for path in folder.rglob("*"):
        inside = path.relative_to(folder)
        if path.is_file() and path.suffix in _CODE_SUFFIXES and "__pycache__" not in inside.parts:
            files[inside.as_posix()] = path
    lines = [f"{name}\0{file_sha256(files[name])}\n" for name in sorted(files)]
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


# --- pins ---------------------------------------------------------------------------


def file_pins(
    *,
    policy_file: Path = POLICY_FILE,
    rulepacks_dir: Path = RULEPACKS_DIR,
    config_dir: Path = CONFIG_DIR,
    bundled_rules: Path = BUNDLED_RULES,
    code_trees: Optional[Dict[str, Path]] = None,
) -> Dict[str, Any]:
    """The hash of every file that can move a verdict, read now."""
    return {
        "policy": {"file_sha256": file_sha256(policy_file)},
        "rulepacks": {p.name: file_sha256(p) for p in sorted(Path(rulepacks_dir).glob("*.yaml"))},
        "bundled_rules_sha256": file_sha256(bundled_rules),
        "config": {
            p.name: file_sha256(p)
            for p in sorted(Path(config_dir).iterdir())
            if p.is_file() and p.suffix in _CODE_SUFFIXES
        },
        "code": {name: tree_sha256(folder) for name, folder in (code_trees or CODE_TREES).items()},
    }


@lru_cache(maxsize=1)
def _deployed_file_pins() -> str:
    # Deployed files do not change while the process runs; kept as text so no
    # caller can change the cached value.
    return json.dumps(file_pins())


def pins(semgrep_version: Optional[str] = None) -> Dict[str, Any]:
    """Every input that can move a verdict, as a hash or a version."""
    from extension_shield.core.analyzers.code_inventory import INVENTORY_VERSION
    from extension_shield.governance.decision_refresh import DECISION_VERSION
    from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION
    from extension_shield.scoring.stored_block import SCORING_VERSION

    files = json.loads(_deployed_file_pins())
    return {
        **files,
        "policy": {
            "version": decision_table.POLICY_VERSION,
            # The document the code decides with, and the data file that holds it.
            "sha256": decision_table.POLICY_SHA256,
            **files["policy"],
        },
        "versions": {
            "decision": DECISION_VERSION,
            "scoring": SCORING_VERSION,
            "inventory": INVENTORY_VERSION,
            "inventory_required": CODE_INVENTORY_VERSION,
            "semgrep": semgrep_version or NOT_RECORDED,
        },
    }


def pin_differences(record: Dict[str, Any], current: Optional[Dict[str, Any]] = None) -> List[str]:
    """Where the record's pins differ from ``current`` (the deployed files by default).

    A Semgrep version the caller does not supply is not compared.
    """
    current = current if current is not None else pins()
    recorded = record.get("pins") if isinstance(record.get("pins"), dict) else {}
    out: List[str] = []

    def walk(path: str, old: Any, new: Any) -> None:
        if isinstance(old, dict) and isinstance(new, dict):
            for key in sorted(set(old) | set(new)):
                walk(f"{path}.{key}" if path else key, old.get(key), new.get(key))
        elif old != new and not (path == "versions.semgrep" and new == NOT_RECORDED):
            out.append(f"{path}: recorded {old!r}, now {new!r}")

    walk("", recorded, current)
    return out


# --- the decision part ---------------------------------------------------------------


def _gate(gate: Any) -> Dict[str, Any]:
    conditions = getattr(gate, "conditions", None) or {}
    return {
        "gate_id": gate.gate_id,
        "decision": getattr(gate, "decision", None),
        "triggered": bool(getattr(gate, "triggered", False)),
        "reasons": [str(reason) for reason in getattr(gate, "reasons", None) or []],
        "conditions": {
            str(code): sorted(str(item) for item in items) for code, items in conditions.items()
        },
    }


def _rule(rule: Any) -> Dict[str, Any]:
    return {
        "rule_id": rule.rule_id,
        "rulepack": getattr(rule, "rulepack", None),
        "verdict": getattr(rule, "verdict", None),
        "advisory": bool(getattr(rule, "advisory", False)),
        # The table reads only whether the rule rests on located evidence.
        "has_evidence": bool(getattr(rule, "evidence_refs", None)),
        "finding": getattr(rule, "finding", None) or None,
        "recommended_action": getattr(rule, "recommended_action", None) or None,
        "explanation": getattr(rule, "explanation", None) or None,
        "matched": [str(item) for item in getattr(rule, "matched", None) or []],
    }


def _code_match(finding: Any) -> Dict[str, Any]:
    return {
        "check_id": finding.check_id,
        "file_path": getattr(finding, "file_path", None),
        "line_number": getattr(finding, "line_number", None),
        "severity": getattr(finding, "severity", None),
    }


def _match_order(match: Dict[str, Any]) -> Tuple:
    line = match["line_number"]
    return (
        match["check_id"],
        match["file_path"] or "",
        -1 if line is None else line,
        match["severity"] or "",
    )


def _org_policy(org_policy: Any, extension_id: str) -> Optional[Dict[str, Any]]:
    if org_policy is None:
        return None
    return {
        # The lists are looked up by this id, so with them the id is an input.
        "extension_id": extension_id,
        "allow_ids": sorted(getattr(org_policy, "allow_ids", None) or []),
        "block_ids": sorted(getattr(org_policy, "block_ids", None) or []),
    }


def _decision(decision: Any, decision_version: Optional[str]) -> Dict[str, Any]:
    return {
        "verdict": decision.verdict.value,
        "authority": decision.authority,
        "deciding_row": decision.deciding_row,
        "policy_version": decision.policy_version,
        "decision_version": decision_version or NOT_RECORDED,
        "insufficient_data": bool(decision.insufficient_data),
        "reasons": list(decision.reasons),
        "assessments": [
            {
                "dimension": a.dimension,
                "level": a.level,
                "coverage": a.coverage,
                "deciding": list(a.deciding_finding_ids),
                "missing": list(a.missing),
            }
            for a in decision.assessments
        ],
    }


def _findings(findings: Iterable[Any], policy: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = []
    for f in sorted(findings, key=lambda finding: finding.finding_id):
        # A report-only claim (policy version 2) counts as none, as in the decision.
        _graded, granted = decision_table.grade(f.claim_id, f.basis, policy)
        level = decision_table.decided_level(f.claim_id, f.basis, policy)
        rows.append(
            {
                "id": f.finding_id,
                "claim": f.claim_id,
                "dimension": f.dimension,
                "impact": f.impact,
                "basis": f.basis,
                "level": level,
                "grant": granted,
                "observations": list(f.observation_ids),
                "qualifiers": list(f.qualifiers),
                "derived_from": list(f.derived_from),
                "derivation_rule": f.derivation_rule,
            }
        )
    return rows


def _observations(observations: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [
        {
            "id": o.observation_id,
            "kind": o.kind,
            "method": o.method,
            "source": o.source,
            "item": o.item,
            "locator": o.locator,
        }
        for _, o in sorted(observations.items())
    ]


# What decision_table.evaluate is called with. A record has a place for each.
TABLE_INPUTS = (
    "extension_id",
    "gate_results",
    "rule_results",
    "sast_findings",
    "subject_id",
    "coverage_gaps",
    "analyzed",
    "org_policy",
)


def decided(
    *,
    scan_id: str,
    given: Dict[str, Any],
    result: Tuple[Any, Iterable[Any], Dict[str, Any]],
    coverage_basis: Optional[Dict[str, Any]] = None,
    semgrep_version: Optional[str] = None,
) -> Dict[str, Any]:
    """The decision part of a record: what the table read, what it derived, and the pins.

    ``given`` is what ``decision_table.evaluate`` was called with, and ``result``
    what it returned. An argument the record has no place for is refused, so a
    record never leaves out an input; that includes a policy other than the
    deployed one. Lists whose order means nothing are sorted, so two scans of
    the same bytes write the same text. It reads no clock.
    """
    from extension_shield.governance.decision_refresh import DECISION_VERSION

    unplaced = sorted(set(given) - set(TABLE_INPUTS))
    if unplaced:
        raise ValueError(f"the record has no place for the table input {', '.join(unplaced)}")
    decision, findings, observations = result
    extension_id = given.get("extension_id") or ""
    record = {
        "record_kind": RECORD_KIND,
        "record_version": RECORD_VERSION,
        "scan": {"scan_id": scan_id, "extension_id": extension_id},
        "inputs": {
            "subject_id": given.get("subject_id"),
            "gates": sorted(
                (_gate(g) for g in given.get("gate_results") or []), key=lambda g: g["gate_id"]
            ),
            "rules": sorted(
                (_rule(r) for r in given.get("rule_results") or []), key=lambda r: r["rule_id"]
            ),
            "code_matches": sorted(
                (_code_match(f) for f in given.get("sast_findings") or []), key=_match_order
            ),
            "coverage": {
                # The gaps keep their order: a coverage review lists them as given.
                "gaps": list(given.get("coverage_gaps") or []),
                "analyzed": bool(given.get("analyzed", True)),
                "basis": coverage_basis or NOT_RECORDED,
            },
            "org_policy": _org_policy(given.get("org_policy"), extension_id),
        },
        "observations": _observations(observations),
        "findings": _findings(findings, decision_table.POLICY),
        "decision": _decision(decision, DECISION_VERSION),
        "pins": pins(semgrep_version),
    }
    # Through its canonical form: plain JSON values that share nothing with the
    # objects they were read from, and a value with no such form is found here.
    return json.loads(canonical(record))


# --- sealing --------------------------------------------------------------------------


def _subject(
    intake: Optional[Dict[str, Any]], identity: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    intake = intake if isinstance(intake, dict) else {}
    identity = identity if isinstance(identity, dict) else {}
    container = identity.get("container")
    return {
        "id": intake.get("subject_id") or identity.get("artifact_id") or NOT_RECORDED,
        "sha256": intake.get("sha256") or identity.get("file_sha256") or NOT_RECORDED,
        "size_bytes": intake.get("size_bytes", identity.get("size_bytes", NOT_RECORDED)),
        "acquisition": (
            {key: intake.get(key) for key in ("source", "host", "hashed")}
            if intake
            else NOT_RECORDED
        ),
        # Read from the bytes after they were named. It describes the subject
        # and is not its identity.
        "container": (
            {
                "type": container,
                "signature": identity.get("signature"),
                "key_id": identity.get("key_id"),
                "payload_sha256": identity.get("payload_sha256"),
            }
            if container
            else NOT_RECORDED
        ),
    }


def content_view(record: Dict[str, Any]) -> Dict[str, Any]:
    """The record without what differs between two scans of the same bytes."""
    view = {k: copy.deepcopy(v) for k, v in record.items() if k not in ("scan", "hashes")}
    runs = view.get("runs")
    if isinstance(runs, list):
        for run in runs:
            if isinstance(run, dict):
                run.pop("duration_ms", None)
                run.pop("late", None)
    return view


def _hashes(record: Dict[str, Any]) -> Dict[str, str]:
    content = digest(content_view(record))
    body = {k: v for k, v in record.items() if k != "hashes"}
    return {
        "algorithm": "sha256",
        "canonical_form": "RFC 8785",
        "content": content,
        "record": digest({**body, "hashes": {"content": content}}),
    }


def seal(record: Dict[str, Any]) -> Dict[str, Any]:
    """A copy of ``record`` with its two hashes, computed now."""
    whole = {k: copy.deepcopy(v) for k, v in record.items() if k != "hashes"}
    whole["hashes"] = _hashes(whole)
    return whole


def sealed(
    draft: Optional[Dict[str, Any]],
    *,
    coordinator: str,
    intake: Optional[Dict[str, Any]] = None,
    identity: Optional[Dict[str, Any]] = None,
    runs: Optional[List[Dict[str, Any]]] = None,
    as_of: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """The finished record: the decision part with its subject and runs, hashed.

    ``coordinator`` is the path that ran the scan and writes the record, one of
    ``COORDINATORS``. ``as_of`` is when the scan ended, now unless given. None
    when the scan made no decision.
    """
    if coordinator not in COORDINATORS:
        raise ValueError("a record is written by the langgraph or the typed coordinator")
    if not isinstance(draft, dict) or draft.get("record_kind") != RECORD_KIND:
        return None
    return seal(
        {
            **draft,
            "scan": {
                **draft.get("scan", {}),
                "as_of": as_of or datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "coordinator": coordinator,
            },
            "subject": _subject(intake, identity),
            "runs": runs if runs else NOT_RECORDED,
            "checks": dict(CHECKS_V1),
        }
    )


# --- reading --------------------------------------------------------------------------


def _major(version: Any) -> Optional[str]:
    return version.split(".", 1)[0] if isinstance(version, str) and version else None


def _minor(version: Any) -> int:
    """The part of a version after the dot, as a number; 0 when there is none."""
    parts = version.split(".") if isinstance(version, str) else []
    return int(parts[1]) if len(parts) > 1 and re.fullmatch("[0-9]+", parts[1]) else 0


def coordinator_of(record: Any) -> Any:
    """``scan.coordinator`` of a record, or None when it has none."""
    scan = record.get("scan") if isinstance(record, dict) else None
    return scan.get("coordinator") if isinstance(scan, dict) else None


def problems(record: Any) -> List[str]:
    """What is wrong with a version-1 record. Empty when it is whole and unchanged."""
    if not isinstance(record, dict) or record.get("record_kind") != RECORD_KIND:
        return ["not an evidence record"]
    if _major(record.get("record_version")) != "1":
        return [f"record version {record.get('record_version')!r} is not version 1"]
    out = [
        f"missing {key}"
        for key in (
            "scan",
            "subject",
            "runs",
            "inputs",
            "observations",
            "findings",
            "decision",
            "pins",
            "checks",
            "hashes",
        )
        if key not in record
    ]
    if out:
        return out
    stated = record["hashes"] if isinstance(record["hashes"], dict) else {}
    try:
        expected = _hashes(record)
    except (TypeError, ValueError) as exc:
        return [f"no canonical form: {exc}"]
    for name in ("content", "record"):
        if stated.get(name) != expected[name]:
            out.append(f"the {name} hash does not match the record")
    if not out and stated != expected:
        out.append("the hashes are not stated as this version states them")
    subject = record["subject"].get("id") if isinstance(record["subject"], dict) else None
    decided_about = (
        record["inputs"].get("subject_id") if isinstance(record["inputs"], dict) else None
    )
    if (
        subject not in (None, NOT_RECORDED)
        and decided_about is not None
        and subject != decided_about
    ):
        out.append("the decision is about other bytes than the subject")
    if _minor(record["record_version"]) >= 1 and coordinator_of(record) not in COORDINATORS:
        out.append("scan.coordinator does not name langgraph or typed")
    return out


def _part(mapping: Any, key: str) -> Dict[str, Any]:
    value = mapping.get(key) if isinstance(mapping, dict) else None
    return value if isinstance(value, dict) else {}


def _stated(mapping: Dict[str, Any], key: str) -> Any:
    return mapping[key] if mapping.get(key) is not None else NOT_RECORDED


def _rows(items: Any, row) -> Any:
    if not isinstance(items, list):
        return NOT_RECORDED
    return [row(item) for item in items if isinstance(item, dict)]


def _version_0(payload: Dict[str, Any]) -> Dict[str, Any]:
    """A scan stored before the record existed, in the record's shape.

    Built from the stored bundle and never written back. What the old format
    does not hold reads "not recorded".
    """
    bundle = payload["governance_bundle"]
    decision = _part(bundle, "decision")
    scoring = _part(bundle, "scoring_v2")
    sast = _part(_part(bundle, "signal_pack"), "sast")
    facts = _part(bundle, "facts")
    rules = _part(bundle, "rule_results")
    table = _part(bundle, "decision_table")
    # The capture tool stores the identity under one name, the API under another.
    identity = payload.get("artifact_identity") or payload.get("artifact")

    subject = _subject(payload.get("intake"), identity)
    if subject["id"] == NOT_RECORDED and isinstance(facts.get("artifact_hash"), str):
        subject["id"] = facts["artifact_hash"]
        subject["sha256"] = facts["artifact_hash"].split(":", 1)[-1]

    record = {
        "record_kind": RECORD_KIND,
        "record_version": "0",
        "scan": {
            "scan_id": _stated(rules, "scan_id"),
            "extension_id": _stated(_part(bundle, "signal_pack"), "extension_id"),
            "as_of": NOT_RECORDED,
        },
        "subject": subject,
        "runs": payload.get("analyzer_runs") or NOT_RECORDED,
        "inputs": {
            "subject_id": _stated(facts, "artifact_hash"),
            "gates": _rows(
                scoring.get("gate_results"),
                lambda gate: {
                    "gate_id": gate.get("gate_id"),
                    "decision": gate.get("decision"),
                    "triggered": gate.get("triggered"),
                    "reasons": gate.get("reasons") or [],
                    # The old format keeps a gate's reasons and not what it rested on.
                    "conditions": NOT_RECORDED,
                },
            ),
            "rules": _rows(
                (
                    [
                        r
                        for r in rules.get("rule_results") or []
                        if isinstance(r, dict) and r.get("rule_id")
                    ]
                    if isinstance(rules.get("rule_results"), list)
                    else None
                ),
                lambda rule: _rule(SimpleNamespace(**rule)),
            ),
            "code_matches": _rows(
                (
                    [
                        m
                        for m in sast.get("deduped_findings") or []
                        if isinstance(m, dict) and m.get("check_id")
                    ]
                    if isinstance(sast.get("deduped_findings"), list)
                    else None
                ),
                lambda match: _code_match(SimpleNamespace(**match)),
            ),
            "coverage": {
                "gaps": (
                    scoring["coverage_review_reasons"]
                    if isinstance(scoring.get("coverage_review_reasons"), list)
                    else NOT_RECORDED
                ),
                "analyzed": (
                    not scoring["insufficient_data"]
                    if isinstance(scoring.get("insufficient_data"), bool)
                    else NOT_RECORDED
                ),
                "basis": NOT_RECORDED,
            },
            "org_policy": NOT_RECORDED,
        },
        "observations": NOT_RECORDED,
        "findings": _rows(
            # Findings are listed when the table made the verdict. An older scan
            # stored the table's findings beside a verdict another engine made;
            # those are not what that verdict rests on.
            table.get("findings") if table.get("authoritative") is True else None,
            lambda finding: {
                "id": finding.get("id"),
                "claim": finding.get("claim"),
                "dimension": finding.get("dimension"),
                "impact": NOT_RECORDED,
                "basis": finding.get("basis"),
                "level": finding.get("level"),
                "grant": finding.get("grant"),
                "observations": NOT_RECORDED,
                "qualifiers": finding.get("qualifiers") or [],
                "derived_from": finding.get("derived_from") or [],
                "derivation_rule": finding.get("rule"),
            },
        ),
        "decision": {
            "verdict": _stated(decision, "final_verdict"),
            "authority": _stated(decision, "final_authority"),
            "deciding_row": _stated(decision, "deciding_row"),
            "policy_version": _stated(decision, "policy_version"),
            "decision_version": _stated(decision, "decision_version"),
            "insufficient_data": _stated(decision, "insufficient_data"),
            "reasons": _stated(decision, "final_reasons"),
            "assessments": _stated(decision, "assessments"),
        },
        "pins": {
            "policy": {
                "version": _stated(decision, "policy_version"),
                "sha256": NOT_RECORDED,
                "file_sha256": NOT_RECORDED,
            },
            "rulepacks": NOT_RECORDED,
            "bundled_rules_sha256": NOT_RECORDED,
            "config": NOT_RECORDED,
            "code": NOT_RECORDED,
            "versions": {
                "decision": _stated(decision, "decision_version"),
                "scoring": _stated(scoring, "scoring_version"),
                "inventory": _stated(sast, "coverage_version"),
                "inventory_required": NOT_RECORDED,
                "semgrep": NOT_RECORDED,
            },
        },
        "checks": dict(CHECKS_V0),
        "hashes": NOT_RECORDED,
    }
    # In the order a version-1 record lists them.
    for rows, order in (
        (record["inputs"]["gates"], lambda gate: str(gate["gate_id"])),
        (record["inputs"]["rules"], lambda rule: rule["rule_id"]),
        (record["inputs"]["code_matches"], _match_order),
        (record["findings"], lambda finding: str(finding["id"])),
    ):
        if isinstance(rows, list):
            rows.sort(key=order)
    # Nothing in the result is shared with the stored scan.
    return copy.deepcopy(record)


def read(payload: Any) -> Dict[str, Any]:
    """The evidence record of a stored scan.

    A scan that holds a version-1 record gives that record, after its hashes
    are checked. A scan stored before the record existed is presented in the
    same shape as version 0; it is never rewritten. Anything else is refused,
    as is a record whose major version this code does not know.
    """
    if not isinstance(payload, dict):
        raise RecordRefused("not a stored scan")
    record = payload if "record_kind" in payload else payload.get("evidence_record")
    if record is not None:
        if not isinstance(record, dict) or record.get("record_kind") != RECORD_KIND:
            raise RecordRefused("not an evidence record")
        major = _major(record.get("record_version"))
        if major != "1":
            raise RecordRefused(f"unknown record version {record.get('record_version')!r}")
        wrong = problems(record)
        if wrong:
            raise RecordRefused("; ".join(wrong))
        return record
    if isinstance(payload.get("governance_bundle"), dict):
        return _version_0(payload)
    raise RecordRefused("the scan holds no decision")


# --- replay ---------------------------------------------------------------------------


def _policy_for(record: Dict[str, Any], policy: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    pinned = record["pins"]["policy"]["sha256"]
    if policy is None:
        policy = decision_table.POLICY
    if decision_table.policy_sha256(policy) != pinned:
        raise RecordRefused(
            "the record was decided under another policy document: "
            f"{record['pins']['policy']['version']}"
        )
    return policy


def replay(
    record: Dict[str, Any], policy: Optional[Dict[str, Any]] = None
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Decide again from a version-1 record alone.

    Reads nothing but the record and the policy document, which must hash to the
    policy the record pins. Returns the decision, the findings and the
    observations in the record's own form.
    """
    from extension_shield.scoring.decision import OrgPolicy

    if not isinstance(record, dict) or _major(record.get("record_version")) != "1":
        raise RecordRefused("only a version-1 record holds what a replay reads")
    wrong = problems(record)
    if wrong:
        raise RecordRefused("; ".join(wrong))
    try:
        policy = _policy_for(record, policy)
    except (KeyError, TypeError) as exc:
        raise RecordRefused(f"the record names no policy: {exc!r}") from exc
    try:
        inputs = record["inputs"]
        decision_version = record["decision"].get("decision_version")
        gates = [SimpleNamespace(**gate) for gate in inputs["gates"]]
        rules = [
            SimpleNamespace(
                **{**rule, "evidence_refs": ["recorded"] if rule["has_evidence"] else []}
            )
            for rule in inputs["rules"]
        ]
        matches = [SimpleNamespace(**match) for match in inputs["code_matches"]]
        org = inputs["org_policy"]
        org_policy = (
            OrgPolicy(block_ids=set(org["block_ids"]), allow_ids=set(org["allow_ids"]))
            if org
            else None
        )
        decision, findings, observations = decision_table.evaluate(
            # Read only with an organisation's lists, which record the id they were looked up by.
            extension_id=org["extension_id"] if org else "",
            gate_results=gates,
            rule_results=rules,
            sast_findings=matches,
            subject_id=inputs["subject_id"],
            coverage_gaps=list(inputs["coverage"]["gaps"]),
            analyzed=inputs["coverage"]["analyzed"],
            org_policy=org_policy,
            policy=policy,
        )
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise RecordRefused(f"the record's inputs are not in the version-1 form: {exc!r}") from exc
    return (
        _decision(decision, decision_version),
        _findings(findings, policy),
        _observations(observations),
    )


def replay_differences(
    record: Dict[str, Any], policy: Optional[Dict[str, Any]] = None
) -> List[str]:
    """Where a replay of the record differs from what the record states. Empty when it agrees."""
    decision, findings, observations = replay(record, policy)
    out = [
        f"decision.{key}: recorded {record['decision'].get(key)!r}, replayed {value!r}"
        for key, value in decision.items()
        if record["decision"].get(key) != value
    ]
    if findings != record["findings"]:
        out.append("the findings differ")
    if observations != record["observations"]:
        out.append("the observations differ")
    return out


def policy_document(policy: Optional[Dict[str, Any]] = None) -> str:
    """The policy document as the data file holds it."""
    policy = decision_table.POLICY if policy is None else policy
    return json.dumps(policy, indent=1, sort_keys=True, default=list) + "\n"
