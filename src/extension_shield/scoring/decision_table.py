"""Evidence-graded decision table (ADR 0006), policy version 3.

Turns what a scan already produced into findings, grades each finding by its
claim's impact and its evidence basis, folds the grades into one assessment per
dimension, and lets `resolve()` pick the verdict row. Nothing here reads a
score.

    project(gates, rules, SAST matches)  -> observations, findings
    derive(findings, fired conditions)   -> findings plus derived findings
    assess(findings, coverage gaps)      -> security, privacy, governance

Policy version 0 was the parity registry in docs/scoring/decision-table-migration.md
§2: every block and review the gates and rulepacks produced was kept as a
provisional grant (owner decision D1). Version 1 changes one thing: the five
code-pattern claims a single bundled-rule match produces (secret_read,
key_capture, network_send, malicious_behavior_pattern and
sensitive_common_capability) are graded as notes. Their patterns match a read
or a call and never check that data leaves, so on their own they do not ask for
review. The joined claims built from them (secret_sent_out, keystrokes_sent_out,
malicious_behavior_confirmed) are unchanged, and two claims are added: a secret
read or key capture with a real send in the package that is not located with it
(secret_read_with_send, keystrokes_with_send) is a concern, as the gate already
asked for review of that case. See docs/scoring/2026-12-code-claims-graded-diff.md.

Version 2 adds two claims from the data-flow rules: data read from a cookie, the
clipboard or the page traced to a network send in the same file
(page_data_sent_out), or passed by a content script to a background script that
sends data out (page_data_relayed_out). Both are report-only: they are recorded
and shown with the level they would have, and no assessment counts them. See
docs/scoring/2026-12-flow-rules-diff.md.

Version 3 counts the two flow claims: a traced flow is static_flow evidence of a
high-impact claim, so a concern. See
docs/scoring/2026-12-code-basis-counted-flows-diff.md.

Gates still decide their own conditions; this module records them as claims, so
the table and the verdict read the same evidence.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

DIMENSIONS = ("security", "privacy", "governance")
LEVELS = ("none", "note", "concern", "violation")
# Basis order from weakest to strongest. `asserted` is not on this chain (ADR 0006 §5 rule 4).
BASES = ("declared", "static_indicator", "static_flow", "runtime_observed")
METHOD_BASIS = {
    "declaration": "declared",
    "pattern": "static_indicator",
    "dataflow": "static_flow",
    "runtime": "runtime_observed",
    "lookup": "asserted",
}
ERROR_SEVERITIES = frozenset({"CRITICAL", "HIGH", "ERROR"})

D1 = "D1 (2026-12-08): keeps a current block or review, for comparison only"


def _claim(
    dimension: str,
    impact: str,
    source: str,
    grant: Optional[str] = None,
    grant_from: str = "declared",
    *,
    report_only: bool = False,
    **derive: Any,
) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"dimension": dimension, "impact": impact, "source": source}
    if report_only:
        entry["report_only"] = True
    if grant:
        entry["grant"] = {"level": grant, "from": grant_from, "justification": D1}
    if derive:
        entry["derive"] = {"requires": [], "any_of": [], "qualifiers": [], **derive}
    return entry


POLICY: Dict[str, Any] = {
    "version": "3",
    "grading": {
        "critical": {
            "declared": "note",
            "static_indicator": "concern",
            "static_flow": "violation",
            "runtime_observed": "violation",
        },
        "high": {
            "declared": "note",
            "static_indicator": "concern",
            "static_flow": "concern",
            "runtime_observed": "violation",
        },
        "moderate": {
            "declared": "note",
            "static_indicator": "note",
            "static_flow": "concern",
            "runtime_observed": "concern",
        },
        "low": {
            "declared": "note",
            "static_indicator": "note",
            "static_flow": "note",
            "runtime_observed": "note",
        },
    },
    "asserted_max": "concern",
    # Claim registry. `source` names today's producer; `grant` raises the level
    # from a basis upward; `derive` makes a claim that needs other claims.
    "claims": {
        "critical_code_pattern": _claim(
            "security",
            "critical",
            "CRITICAL_SAST critical-severity match",
            "violation",
            "static_indicator",
        ),
        "credential_interception_pattern": _claim(
            "security",
            "critical",
            "CRITICAL_SAST blocking behavior rule",
            "violation",
            "static_indicator",
        ),
        "external_code": _claim(
            "governance",
            "critical",
            "PURPOSE_MISMATCH remote or decoded code",
            "violation",
            "static_indicator",
        ),
        # A bare match of a read or a call: moderate, so a pattern alone is a note
        # and a traced flow (static_flow) a concern. The joined claims below carry
        # the source-and-send case (policy version 1).
        "secret_read": _claim("governance", "moderate", "PURPOSE_MISMATCH secret read"),
        "key_capture": _claim("governance", "moderate", "PURPOSE_MISMATCH key capture"),
        "network_send": _claim("governance", "moderate", "PURPOSE_MISMATCH send"),
        "unusual_domain": _claim("governance", "high", "PURPOSE_MISMATCH unusual hardcoded domain"),
        "malicious_behavior_pattern": _claim(
            "governance", "moderate", "PURPOSE_MISMATCH named malicious behavior"
        ),
        "sensitive_common_capability": _claim(
            "governance", "moderate", "PURPOSE_MISMATCH sensitive but common capability"
        ),
        "capability_exceeds_purpose": _claim(
            "governance",
            "high",
            "PURPOSE_MISMATCH simple purpose with clipboard, network or capture",
            "concern",
        ),
        "restricted_permission": _claim(
            "governance", "high", "TOS_VIOLATION restricted permission", "concern"
        ),
        "open_external_connect": _claim(
            "governance", "high", "TOS_VIOLATION externally_connectable open to any site", "concern"
        ),
        "restricted_capability_code": _claim(
            "governance", "high", "TOS_VIOLATION code tied to a restricted permission"
        ),
        "protected_service_access": _claim(
            "governance", "high", "TOS_VIOLATION protected visa site access"
        ),
        "protected_service_capability": _claim(
            "governance",
            "moderate",
            "TOS_VIOLATION injection, capture or partner endpoint declared",
        ),
        "protected_service_code": _claim(
            "governance", "high", "TOS_VIOLATION automation pattern or partner endpoint in code"
        ),
        "sensitive_permission": _claim(
            "privacy", "moderate", "SENSITIVE_EXFIL sensitive permission"
        ),
        "network_permission": _claim("privacy", "moderate", "SENSITIVE_EXFIL network permission"),
        "network_code_pattern": _claim(
            "privacy", "moderate", "SENSITIVE_EXFIL network code pattern"
        ),
        "no_privacy_policy": _claim("privacy", "moderate", "SENSITIVE_EXFIL no privacy policy"),
        # Report-only in policy version 2; graded from version 3. A traced flow
        # (static_flow) of a high-impact claim is a concern.
        "page_data_sent_out": _claim(
            "governance",
            "high",
            "PURPOSE_MISMATCH data-flow rule: cookie, clipboard or page data to a network send, same file",
        ),
        "page_data_relayed_out": _claim(
            "governance",
            "high",
            "PURPOSE_MISMATCH data-flow rule: content script passes such data to a background script that sends",
        ),
        # Derived claims. `established_by` is the gate condition that checked the
        # join or count; gates are ported to registry rules later.
        "secret_sent_out": _claim(
            "governance",
            "critical",
            "PURPOSE_MISMATCH secret read and send, same file, in window",
            "violation",
            "static_indicator",
            requires=["secret_read", "network_send"],
            qualifiers=["co_located"],
            established_by="PURPOSE_MISMATCH.secret_sent",
        ),
        "keystrokes_sent_out": _claim(
            "governance",
            "critical",
            "PURPOSE_MISMATCH key capture and send, same file, in window",
            "violation",
            "static_indicator",
            requires=["key_capture", "network_send"],
            qualifiers=["co_located"],
            established_by="PURPOSE_MISMATCH.keys_sent",
        ),
        # Policy version 1: a read and a real send both present, in any files. The
        # standalone claims are notes, so this keeps the case where the read and
        # the send sit in different parts of the extension under review.
        "secret_read_with_send": _claim(
            "governance",
            "high",
            "PURPOSE_MISMATCH secret read and a send in the package, not located together",
            requires=["secret_read", "network_send"],
            established_by="PURPOSE_MISMATCH.secret_with_send",
        ),
        "keystrokes_with_send": _claim(
            "governance",
            "high",
            "PURPOSE_MISMATCH key capture and a send in the package, not located together",
            requires=["key_capture", "network_send"],
            established_by="PURPOSE_MISMATCH.keys_with_send",
        ),
        "malicious_behavior_confirmed": _claim(
            "governance",
            "critical",
            "PURPOSE_MISMATCH named malicious behavior, located or corroborated",
            "violation",
            "static_indicator",
            requires=["malicious_behavior_pattern"],
            established_by="PURPOSE_MISMATCH.malicious_confirmed",
        ),
        "privileged_bridge": _claim(
            "governance",
            "critical",
            "TOS_VIOLATION restricted permission with open externally_connectable",
            "violation",
            requires=["restricted_permission", "open_external_connect"],
            established_by="TOS_VIOLATION.privileged_bridge",
        ),
        "restricted_capability_in_use": _claim(
            "governance",
            "critical",
            "TOS_VIOLATION restricted permission with code tied to it",
            "violation",
            "static_indicator",
            requires=["restricted_permission", "restricted_capability_code"],
            established_by="TOS_VIOLATION.restricted_capability_in_use",
        ),
        "protected_service_automation": _claim(
            "governance",
            "critical",
            "TOS_VIOLATION protected visa site with automation capability",
            "violation",
            requires=["protected_service_access"],
            any_of=["protected_service_capability", "protected_service_code"],
            established_by="TOS_VIOLATION.protected_service_automation",
        ),
        "undisclosed_data_exposure": _claim(
            "privacy",
            "high",
            "SENSITIVE_EXFIL two of sensitive permission, network, no privacy policy",
            "concern",
            any_of=[
                "sensitive_permission",
                "network_permission",
                "network_code_pattern",
                "no_privacy_policy",
            ],
            established_by="SENSITIVE_EXFIL.exposure",
        ),
        # Bundled-rule matches no claim uses. Residual rule A (owner decision D3 open).
        "unclassified_code_finding.error": _claim(
            "security", "high", "Any other bundled-rule match, error severity"
        ),
        "unclassified_code_finding.warning": _claim(
            "security", "low", "Any other bundled-rule match, warning severity or lower"
        ),
    },
    # Gate condition -> claim, the method of the run that produced it, and what
    # the condition's items are.
    "sources": {
        "CRITICAL_SAST.critical_match": ("critical_code_pattern", "pattern", "rule_id"),
        "CRITICAL_SAST.high_blocking_behavior": (
            "credential_interception_pattern",
            "pattern",
            "rule_id",
        ),
        "PURPOSE_MISMATCH.external_code": ("external_code", "pattern", "rule_id"),
        "PURPOSE_MISMATCH.secret_read": ("secret_read", "pattern", "rule_id"),
        "PURPOSE_MISMATCH.key_capture": ("key_capture", "pattern", "rule_id"),
        "PURPOSE_MISMATCH.network_send": ("network_send", "pattern", "rule_id"),
        "PURPOSE_MISMATCH.unusual_domain": ("unusual_domain", "pattern", "rule_id"),
        "PURPOSE_MISMATCH.malicious_pattern": ("malicious_behavior_pattern", "pattern", "rule_id"),
        "PURPOSE_MISMATCH.common_capability": ("sensitive_common_capability", "pattern", "rule_id"),
        "PURPOSE_MISMATCH.purpose_exceeded": (
            "capability_exceeds_purpose",
            "declaration",
            "manifest",
        ),
        "TOS_VIOLATION.restricted_permission": ("restricted_permission", "declaration", "manifest"),
        "TOS_VIOLATION.open_external_connect": ("open_external_connect", "declaration", "manifest"),
        "TOS_VIOLATION.restricted_capability_code": (
            "restricted_capability_code",
            "pattern",
            "rule_id",
        ),
        "TOS_VIOLATION.protected_service_access": (
            "protected_service_access",
            "declaration",
            "manifest",
        ),
        "TOS_VIOLATION.protected_service_capability": (
            "protected_service_capability",
            "declaration",
            "manifest",
        ),
        "TOS_VIOLATION.protected_service_code": ("protected_service_code", "pattern", "code_text"),
        "SENSITIVE_EXFIL.sensitive_permission": ("sensitive_permission", "declaration", "manifest"),
        "SENSITIVE_EXFIL.network_permission": ("network_permission", "declaration", "manifest"),
        "SENSITIVE_EXFIL.network_code": ("network_code_pattern", "pattern", "rule_id"),
        "SENSITIVE_EXFIL.no_privacy_policy": ("no_privacy_policy", "declaration", "listing"),
        "PURPOSE_MISMATCH.data_sent": ("page_data_sent_out", "dataflow", "flow_rule_id"),
        "PURPOSE_MISMATCH.data_relayed": ("page_data_relayed_out", "dataflow", "flow_rule_id"),
    },
    # Rulepack results, by the rule's class. Claim id: rulepack.<class>:<rule id>.
    "rulepack": {
        "block": _claim("governance", "critical", "Non-advisory rulepack BLOCK rule", "violation"),
        "review": _claim("governance", "high", "Non-advisory rulepack review rule", "concern"),
        "advisory": _claim("governance", "low", "Advisory rulepack rule"),
    },
    # ADR 0006 §7, evaluated in resolve().
    "rows": {
        "R1": "organization blocklist -> BLOCK",
        "R2": "organization exception -> ALLOW (exception)",
        "R3": "any dimension at violation -> BLOCK",
        "R4": "any dimension at concern -> NEEDS_REVIEW",
        "R5": "any dimension's required coverage not complete -> NEEDS_REVIEW",
        "R6": "otherwise -> ALLOW, with the scope note",
    },
    "required_coverage": (
        "every inventoried code unit analyzed by the bundled rules at the required "
        "inventory version, with no scan error (the engine's coverage reasons)"
    ),
}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=list).encode()


def policy_sha256(policy: Dict[str, Any]) -> str:
    """The hash a decision records for the policy document it was decided under."""
    return hashlib.sha256(_canonical(policy)).hexdigest()


POLICY_SHA256 = policy_sha256(POLICY)
POLICY_VERSION = f"{POLICY['version']}+{POLICY_SHA256[:12]}"


# =============================================================================
# RECORDS
# =============================================================================


@dataclass(frozen=True)
class Observation:
    """A located fact, with no judgement attached."""

    observation_id: str
    kind: str  # rule_match | flow_match | code_match | manifest_fact | listing_fact
    method: str  # declaration | pattern | dataflow | runtime | lookup
    source: str  # producing analyzer
    subject_id: Optional[str]  # artifact content hash
    item: str  # rule id, permission, domain or pattern
    locator: Optional[str] = None  # path:line


@dataclass(frozen=True)
class Finding:
    """A claim, its dimension and impact, and the basis of its evidence."""

    finding_id: str
    claim_id: str
    dimension: str
    impact: str
    basis: str
    observation_ids: Tuple[str, ...]
    qualifiers: Tuple[str, ...] = ()
    derived_from: Tuple[str, ...] = ()
    derivation_rule: Optional[str] = None


@dataclass(frozen=True)
class Assessment:
    """One dimension: its worst level and, kept apart, its coverage."""

    dimension: str
    level: str
    coverage: str  # complete | partial | none
    deciding_finding_ids: Tuple[str, ...]
    missing: Tuple[str, ...] = ()


# =============================================================================
# REGISTRY LOOKUPS AND GRADING
# =============================================================================


def claim_entry(claim_id: str, policy: Dict[str, Any] = POLICY) -> Dict[str, Any]:
    """The registry entry for a claim; rulepack claims share their class's entry."""
    if claim_id.startswith("rulepack."):
        rule_class = claim_id.split(":", 1)[0].split(".", 1)[1]
        return policy["rulepack"][rule_class]
    return policy["claims"][claim_id]


def _rank(order: Sequence[str], value: str) -> int:
    return order.index(value)


def grade(claim_id: str, basis: str, policy: Dict[str, Any] = POLICY) -> Tuple[str, bool]:
    """The level a claim reaches at a basis, and whether a grant set it."""
    entry = claim_entry(claim_id, policy)
    if basis == "asserted":
        return policy["asserted_max"], False
    level = policy["grading"][entry["impact"]][basis]
    grant = entry.get("grant")
    if (
        grant
        and _rank(BASES, basis) >= _rank(BASES, grant["from"])
        and _rank(LEVELS, grant["level"]) > _rank(LEVELS, level)
    ):
        return grant["level"], True
    return level, False


def is_report_only(claim_id: str, policy: Dict[str, Any] = POLICY) -> bool:
    """Whether a claim is recorded and shown but counted by no assessment."""
    return bool(claim_entry(claim_id, policy).get("report_only"))


def decided_level(claim_id: str, basis: str, policy: Dict[str, Any] = POLICY) -> str:
    """The level a finding counts with: its grade, or none for a report-only claim."""
    return "none" if is_report_only(claim_id, policy) else grade(claim_id, basis, policy)[0]


def validate_policy(policy: Dict[str, Any] = POLICY) -> List[str]:
    """Problems that make a policy document invalid (ADR 0006 §5, §6, §9)."""
    problems: List[str] = []
    for impact, row in policy["grading"].items():
        ranks = [_rank(LEVELS, row[basis]) for basis in BASES]
        if ranks != sorted(ranks):
            problems.append(f"grading row {impact} falls left to right")
    if _rank(LEVELS, policy["asserted_max"]) > _rank(LEVELS, "concern"):
        problems.append("an assertion may reach above concern")
    entries = dict(policy["claims"])
    entries.update({f"rulepack.{name}:*": entry for name, entry in policy["rulepack"].items()})
    for claim_id, entry in entries.items():
        if entry["dimension"] not in DIMENSIONS:
            problems.append(f"{claim_id}: unknown dimension")
        if entry["impact"] not in policy["grading"]:
            problems.append(f"{claim_id}: unknown impact")
        if "report_only" in entry and entry["report_only"] is not True:
            problems.append(f"{claim_id}: report_only is true or absent")
        grant = entry.get("grant")
        if grant and (
            grant["level"] not in LEVELS
            or grant["from"] not in BASES
            or not grant.get("justification")
        ):
            problems.append(f"{claim_id}: grant needs a level, a basis and a justification")
        derive = entry.get("derive")
        if derive:
            inputs = derive["requires"] + derive["any_of"]
            if not inputs:
                problems.append(f"{claim_id}: derivation has no inputs")
            for name in inputs:
                if name not in policy["claims"] or "derive" in policy["claims"][name]:
                    problems.append(f"{claim_id}: input {name} is not a registered base claim")
            if not derive.get("established_by"):
                problems.append(f"{claim_id}: derivation names no rule")
            if set(derive) - {"requires", "any_of", "qualifiers", "established_by"}:
                problems.append(f"{claim_id}: derivation may only require presence")
    for key, (claim_id, method, _items) in policy["sources"].items():
        if claim_id not in policy["claims"] or "derive" in policy["claims"][claim_id]:
            problems.append(f"source {key}: {claim_id} is not a base claim")
        if method not in METHOD_BASIS:
            problems.append(f"source {key}: unknown method {method}")
    return problems


# =============================================================================
# PROJECT, DERIVE, ASSESS
# =============================================================================


def _short_hash(*parts: Any) -> str:
    return hashlib.sha256(_canonical(parts)).hexdigest()[:16]


def _locator(finding: Any) -> Optional[str]:
    path = getattr(finding, "file_path", None)
    if not path:
        return None
    line = getattr(finding, "line_number", None)
    return f"{path}:{line}" if line else path


_ITEM_KIND = {
    "rule_id": ("rule_match", "semgrep.bundled"),
    # A data-flow rule's id (config/flow_semgrep_rules.yaml, its own Semgrep run).
    "flow_rule_id": ("flow_match", "semgrep.flow"),
    "code_text": ("code_match", "semgrep.bundled"),
    "manifest": ("manifest_fact", "manifest"),
    "listing": ("listing_fact", "store_listing"),
}


class _Collector:
    def __init__(self, subject_id: Optional[str], locations: Dict[str, List[Optional[str]]]):
        self.subject_id = subject_id
        self.locations = locations
        self.observations: Dict[str, Observation] = {}
        self.support: Dict[str, Set[str]] = {}

    def observe(self, claim_id: str, method: str, items_are: str, item: str) -> None:
        kind, source = _ITEM_KIND[items_are]
        locators = (self.locations.get(item) or [None]) if items_are == "rule_id" else [None]
        for locator in locators:
            obs_id = _short_hash(kind, source, self.subject_id, item, locator)
            self.observations[obs_id] = Observation(
                obs_id, kind, method, source, self.subject_id, item, locator
            )
            self.support.setdefault(claim_id, set()).add(obs_id)


def _basis_of(observations: Iterable[Observation]) -> str:
    """A claim's basis is set by the method of the runs that observed it; the strongest wins."""
    bases = [METHOD_BASIS[o.method] for o in observations]
    chain = [b for b in bases if b in BASES]
    if chain:
        return max(chain, key=lambda b: _rank(BASES, b))
    return bases[0]


def project(
    *,
    gate_results: Iterable[Any],
    rule_results: Iterable[Any],
    sast_findings: Iterable[Any],
    subject_id: Optional[str],
    policy: Dict[str, Any] = POLICY,
) -> Tuple[Dict[str, Observation], List[Finding], Set[str]]:
    """Findings from stored gate conditions, rulepack results and SAST matches.

    Returns the observations, the base findings, and the gate conditions that
    fired (some establish derived claims).
    """
    sast_findings = list(sast_findings or [])
    locations: Dict[str, List[Optional[str]]] = {}
    for f in sast_findings:
        locations.setdefault(f.check_id, []).append(_locator(f))
    collector = _Collector(subject_id, locations)
    fired: Set[str] = set()
    consumed: Set[str] = set()

    for gate in gate_results or []:
        # A gate records conditions when it fires. The one exception is a traced
        # data flow, recorded even when its gate allows (policy version 2).
        for code, items in (getattr(gate, "conditions", None) or {}).items():
            key = f"{gate.gate_id}.{code}"
            fired.add(key)
            source = policy["sources"].get(key)
            if source is None:
                continue
            claim_id, method, items_are = source
            for item in items:
                if items_are == "rule_id":
                    consumed.add(item)
                collector.observe(claim_id, method, items_are, item)

    for rule in rule_results or []:
        verdict = getattr(rule, "verdict", None)
        if verdict not in ("BLOCK", "NEEDS_REVIEW"):
            continue
        rule_class = (
            "advisory"
            if getattr(rule, "advisory", False)
            else ("block" if verdict == "BLOCK" else "review")
        )
        method = "pattern" if getattr(rule, "evidence_refs", None) else "declaration"
        claim_id = f"rulepack.{rule_class}:{rule.rule_id}"
        kind = "code_text" if method == "pattern" else "manifest"
        collector.observe(claim_id, method, kind, rule.rule_id)

    for f in sast_findings:
        if f.check_id in consumed:
            continue
        severity = (getattr(f, "severity", "") or "").upper()
        tier = "error" if severity in ERROR_SEVERITIES else "warning"
        collector.observe(f"unclassified_code_finding.{tier}", "pattern", "rule_id", f.check_id)

    findings = []
    for claim_id, obs_ids in sorted(collector.support.items()):
        entry = claim_entry(claim_id, policy)
        observed = [collector.observations[i] for i in sorted(obs_ids)]
        findings.append(
            Finding(
                finding_id=f"{claim_id}#{_short_hash(sorted(obs_ids))[:8]}",
                claim_id=claim_id,
                dimension=entry["dimension"],
                impact=entry["impact"],
                basis=_basis_of(observed),
                observation_ids=tuple(sorted(obs_ids)),
            )
        )
    return collector.observations, findings, fired


def derive(
    findings: Sequence[Finding], fired: Set[str], policy: Dict[str, Any] = POLICY
) -> List[Finding]:
    """Add derived findings. Never removes one; requires presence only.

    A derived finding takes the weakest basis among its behavioral inputs;
    declared inputs are preconditions and never raise it.
    """
    by_claim = {f.claim_id: f for f in findings}
    out = list(findings)
    for claim_id, entry in sorted(policy["claims"].items()):
        rule = entry.get("derive")
        if not rule or rule["established_by"] not in fired:
            continue
        if any(name not in by_claim for name in rule["requires"]):
            continue
        optional = [by_claim[name] for name in rule["any_of"] if name in by_claim]
        if rule["any_of"] and not optional:
            continue
        inputs = [by_claim[name] for name in rule["requires"]] + optional
        behavioral = [f.basis for f in inputs if f.basis in BASES and f.basis != "declared"]
        basis = min(behavioral, key=lambda b: _rank(BASES, b)) if behavioral else "declared"
        obs_ids = tuple(sorted({i for f in inputs for i in f.observation_ids}))
        out.append(
            Finding(
                finding_id=f"{claim_id}#{_short_hash(obs_ids)[:8]}",
                claim_id=claim_id,
                dimension=entry["dimension"],
                impact=entry["impact"],
                basis=basis,
                observation_ids=obs_ids,
                qualifiers=tuple(rule["qualifiers"]),
                derived_from=tuple(sorted(f.finding_id for f in inputs)),
                derivation_rule=rule["established_by"],
            )
        )
    return out


def assess(
    findings: Sequence[Finding],
    coverage_gaps: Sequence[str],
    *,
    analyzed: bool = True,
    policy: Dict[str, Any] = POLICY,
) -> Tuple[Assessment, Assessment, Assessment]:
    """One assessment per dimension. Coverage never changes a level.

    Every dimension needs the same coverage in policy versions 0 to 2, so the gaps
    apply to all three. `analyzed` False means no code analysis ran at all. A
    report-only claim counts as none.
    """
    gaps = tuple(dict.fromkeys(g for g in coverage_gaps if g))
    coverage = "complete" if not gaps else ("partial" if analyzed else "none")
    out = []
    for dimension in DIMENSIONS:
        graded = [
            (decided_level(f.claim_id, f.basis, policy), f)
            for f in findings
            if f.dimension == dimension
        ]
        level = max((lv for lv, _ in graded), key=lambda lv: _rank(LEVELS, lv), default="none")
        deciding = (
            tuple(sorted(f.finding_id for lv, f in graded if lv == level))
            if level != "none"
            else ()
        )
        out.append(Assessment(dimension, level, coverage, deciding, gaps))
    return tuple(out)  # type: ignore[return-value]


def evaluate(
    *,
    extension_id: str,
    gate_results: Iterable[Any],
    rule_results: Iterable[Any],
    sast_findings: Iterable[Any],
    subject_id: Optional[str],
    coverage_gaps: Sequence[str],
    analyzed: bool = True,
    org_policy: Any = None,
    policy: Dict[str, Any] = POLICY,
) -> Tuple[Any, List[Finding], Dict[str, Observation]]:
    """Project, derive, assess, then resolve() in table mode."""
    from extension_shield.scoring.decision import resolve

    gate_results, rule_results = list(gate_results or []), list(rule_results or [])
    observations, findings, fired = project(
        gate_results=gate_results,
        rule_results=rule_results,
        sast_findings=sast_findings,
        subject_id=subject_id,
        policy=policy,
    )
    findings = derive(findings, fired, policy)
    assessments = assess(findings, coverage_gaps, analyzed=analyzed, policy=policy)
    decision = resolve(
        extension_id=extension_id,
        assessments=assessments,
        policy_version=(
            POLICY_VERSION
            if policy is POLICY
            else f"{policy['version']}+{policy_sha256(policy)[:12]}"
        ),
        org_policy=org_policy,
    )
    decision.reasons = plain_reasons(decision, findings, gate_results, rule_results, policy)
    return decision, findings, observations


def plain_reasons(
    decision: Any,
    findings: Sequence[Finding],
    gate_results: Sequence[Any],
    rule_results: Sequence[Any],
    policy: Dict[str, Any] = POLICY,
) -> List[str]:
    """The reasons of a block or a review, as their sources worded them.

    resolve() names the deciding findings by id. A report needs sentences, so
    each deciding finding is replaced by what produced it: the gate's reasons, the
    rule's finding sentence, or a count of unclassified code matches. A coverage
    review gives every gap. The ids stay in the assessments.
    """
    if decision.deciding_row == "R5":
        gaps = [m for a in decision.assessments if a.coverage != "complete" for m in a.missing]
        return list(dict.fromkeys(gaps)) or list(decision.reasons)
    level = {"R3": "violation", "R4": "concern"}.get(decision.deciding_row)
    if level is None:
        return list(decision.reasons)
    deciding = {
        finding_id
        for a in decision.assessments
        if a.level == level
        for finding_id in a.deciding_finding_ids
    }
    gates_of: Dict[str, List[str]] = {}
    for key, source in policy["sources"].items():
        gates_of.setdefault(source[0], []).append(key.split(".")[0])
    for claim_id, entry in policy["claims"].items():
        if entry.get("derive"):
            gates_of.setdefault(claim_id, []).append(
                entry["derive"]["established_by"].split(".")[0]
            )
    gates = {g.gate_id: g for g in gate_results if getattr(g, "triggered", False)}
    rules = {r.rule_id: r for r in rule_results}
    from_gates: List[str] = []
    from_rules: List[str] = []
    code_matches = 0
    for finding in sorted(findings, key=lambda f: f.finding_id):
        if finding.finding_id not in deciding:
            continue
        if finding.claim_id.startswith("rulepack."):
            rule = rules.get(finding.claim_id.split(":", 1)[1])
            text = (
                getattr(rule, "finding", None)
                or getattr(rule, "recommended_action", None)
                or getattr(rule, "explanation", None)
            )
            if text:
                from_rules.append(text)
        elif finding.claim_id.startswith("unclassified_code_finding."):
            code_matches += len(finding.observation_ids)
        else:
            for gate_id in gates_of.get(finding.claim_id, []):
                gate = gates.get(gate_id)
                from_gates.extend(list(getattr(gate, "reasons", None) or [])[:2])
    reasons = from_gates + from_rules
    if code_matches:
        reasons.append(
            f"Static analysis matched {code_matches} code pattern"
            f"{'s' if code_matches != 1 else ''} that need{'s' if code_matches == 1 else ''} review"
        )
    return list(dict.fromkeys(reasons)) or list(decision.reasons)


# Where a manifest or listing fact came from, as a report names it.
_FACT_SOURCE = {"manifest_fact": "manifest", "listing_fact": "store listing"}
MAX_FACTS = 8


def _facts(
    finding: Finding,
    observations: Dict[str, Observation],
    matched: Dict[str, List[str]],
) -> List[Dict[str, str]]:
    """What a finding rests on besides code locations: the permission, host or
    listing fact a gate saw, or what a policy rule's condition matched.

    A rulepack observation's item is the rule id, which names the rule and not the
    fact, so a rule's facts come from its result instead.
    """
    if finding.claim_id.startswith("rulepack."):
        rule_id = finding.claim_id.split(":", 1)[1]
        return [{"source": "policy rule", "item": m} for m in matched.get(rule_id, [])][:MAX_FACTS]
    seen = sorted(
        {
            (observations[i].kind, observations[i].item)
            for i in finding.observation_ids
            if i in observations and observations[i].kind in _FACT_SOURCE
        }
    )
    return [{"source": _FACT_SOURCE[kind], "item": item} for kind, item in seen][:MAX_FACTS]


def summarize(
    decision: Any,
    findings: Sequence[Finding],
    observations: Dict[str, Observation],
    policy: Dict[str, Any] = POLICY,
    rule_results: Iterable[Any] = (),
) -> Dict[str, Any]:
    """The stored practice-mode record for one scan.

    `rule_results` gives a rulepack finding what its rule matched. Facts and
    examples describe a finding; they never change an id, a level or the verdict.
    """
    rule_results = [r for r in rule_results or [] if getattr(r, "rule_id", None)]
    matched = {r.rule_id: list(getattr(r, "matched", None) or []) for r in rule_results}
    stated = {r.rule_id: getattr(r, "finding", None) or None for r in rule_results}
    rows = []
    for f in findings:
        level, granted = grade(f.claim_id, f.basis, policy)
        report_only = is_report_only(f.claim_id, policy)
        located = [
            observations[i].locator
            for i in f.observation_ids
            if i in observations and observations[i].locator
        ]
        row = {
            "id": f.finding_id,
            "claim": f.claim_id,
            "dimension": f.dimension,
            "basis": f.basis,
            # A report-only claim shows none here, so no report counts it, and
            # the level it would have under report_only_level.
            "level": "none" if report_only else level,
            "grant": granted,
            "qualifiers": list(f.qualifiers),
            "derived_from": list(f.derived_from),
            "rule": f.derivation_rule,
            "observations": len(f.observation_ids),
            "examples": sorted(set(located))[:3],
            "facts": _facts(f, observations, matched),
            # A rule finding's own sentence; other claims are worded by the report.
            "title": (
                stated.get(f.claim_id.split(":", 1)[1])
                if f.claim_id.startswith("rulepack.")
                else None
            ),
        }
        if report_only:
            row["report_only"] = True
            row["report_only_level"] = level
        rows.append(row)
    return {
        "verdict": decision.verdict.value,
        "authority": decision.authority,
        "reasons": list(decision.reasons)[:4],
        "deciding_row": decision.deciding_row,
        "policy_version": decision.policy_version,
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
        "findings": rows,
    }


def stored_record(summary: Dict[str, Any], *, authoritative: bool) -> Dict[str, Any]:
    """What a scan stores, and a detail endpoint serves, for the table decision.

    `authoritative` says whether the table produced the verdict. When it is
    False the record explains what the table would decide and is not the verdict.
    """
    return {"authoritative": authoritative, **summary}


def decision_fields(summary: Dict[str, Any]) -> Dict[str, Any]:
    """The table's part of a stored decision: the row, the policy, the assessments."""
    return {
        "deciding_row": summary["deciding_row"],
        "policy_version": summary["policy_version"],
        "assessments": summary["assessments"],
    }
