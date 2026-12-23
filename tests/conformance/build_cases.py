"""The conformance cases of the independent verifier (tools/verifier/).

A record case is a small evidence record made from synthetic inputs and decided
by today's decision table, or such a record changed on purpose, with what the
verifier must say about it. A grade case states every grading cell and every
claim's grade under one policy. Nothing here comes from a real scan, and no id
is a store id.

    python tests/conformance/build_cases.py           # rewrite tests/conformance/cases/
    python tests/conformance/build_cases.py --check   # exit 1 when a stored case is out of date

tests/conformance/test_conformance_cases.py checks that the stored cases are the
ones this file builds and that the scanner agrees with each of them.
tools/verifier/test/ checks the verifier against the same files.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from extension_shield.governance import evidence_record as er
from extension_shield.scoring import decision_table

HERE = Path(__file__).resolve().parent
CASES = HERE / "cases"
POLICY_DIR = Path(decision_table.__file__).resolve().parent / "policy"
POLICY_VERSIONS = ("0", "1", "2", "3")

EXTENSION = "example-extension"
OTHER_EXTENSION = "another-example-extension"
SUBJECT = "sha256:" + hashlib.sha256(b"extensionshield conformance subject").hexdigest()
AS_OF = "2026-01-01T00:00:00+00:00"
NR = er.NOT_RECORDED
DELETE = object()

# --- inputs, in the record's form -------------------------------------------------------


def gate(
    gate_id: str,
    *,
    triggered: bool = False,
    reasons: Sequence[str] = (),
    conditions: Optional[Dict[str, Sequence[str]]] = None,
) -> Dict[str, Any]:
    return {
        "gate_id": gate_id,
        "decision": "BLOCK" if triggered else "ALLOW",
        "triggered": triggered,
        "reasons": list(reasons),
        "conditions": {code: sorted(items) for code, items in (conditions or {}).items()},
    }


def rule(
    rule_id: str,
    verdict: str,
    *,
    advisory: bool = False,
    has_evidence: bool = False,
    finding: Optional[str] = None,
    recommended_action: Optional[str] = None,
    explanation: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "rule_id": rule_id,
        "rulepack": "EXAMPLE_PACK",
        "verdict": verdict,
        "advisory": advisory,
        "has_evidence": has_evidence,
        "finding": finding,
        "recommended_action": recommended_action,
        "explanation": explanation,
        "matched": [],
    }


def match(
    check_id: str,
    line: Optional[int] = 1,
    *,
    path: Optional[str] = "src/example.js",
    severity: Optional[str] = "WARNING",
) -> Dict[str, Any]:
    return {"check_id": check_id, "file_path": path, "line_number": line, "severity": severity}


def org(*, allow: Sequence[str] = (), block: Sequence[str] = ()) -> Dict[str, Any]:
    return {"extension_id": EXTENSION, "allow_ids": sorted(allow), "block_ids": sorted(block)}


def inputs(
    *,
    gates: Sequence[Dict[str, Any]] = (),
    rules: Sequence[Dict[str, Any]] = (),
    matches: Sequence[Dict[str, Any]] = (),
    gaps: Sequence[str] = (),
    analyzed: bool = True,
    org_policy: Optional[Dict[str, Any]] = None,
    subject_id: Optional[str] = SUBJECT,
) -> Dict[str, Any]:
    return {
        "subject_id": subject_id,
        "gates": sorted(gates, key=lambda g: g["gate_id"]),
        "rules": sorted(rules, key=lambda r: r["rule_id"]),
        "code_matches": sorted(matches, key=er._match_order),  # pylint: disable=protected-access
        "coverage": {"gaps": list(gaps), "analyzed": analyzed, "basis": NR},
        "org_policy": org_policy,
    }


# --- records ------------------------------------------------------------------------


def policy(version: str) -> Dict[str, Any]:
    return json.loads((POLICY_DIR / f"policy-{version}.json").read_text(encoding="utf-8"))


def policy_pin(version: str) -> Dict[str, str]:
    document = policy(version)
    sha = decision_table.policy_sha256(document)
    data = (POLICY_DIR / f"policy-{version}.json").read_bytes()
    return {
        "version": f"{document['version']}+{sha[:12]}",
        "sha256": sha,
        "file_sha256": hashlib.sha256(data).hexdigest(),
    }


def record(
    name: str,
    given: Dict[str, Any],
    version: str = "2",
    *,
    record_version: str = "1.0",
    coordinator: Optional[str] = None,
) -> Dict[str, Any]:
    """A sealed record whose decision part is what today's table derives from ``given``.

    Version 1.0 unless ``record_version`` says otherwise; from version 1.1 the
    scan part names the path that wrote the record, ``coordinator``.
    """
    subject_id = given["subject_id"]
    scan = {"scan_id": f"conformance-{name}", "extension_id": EXTENSION, "as_of": AS_OF}
    if coordinator is not None:
        scan["coordinator"] = coordinator
    draft = {
        "record_kind": er.RECORD_KIND,
        "record_version": record_version,
        "scan": scan,
        "subject": {
            "id": subject_id or NR,
            "sha256": subject_id.split(":", 1)[1] if subject_id else NR,
            "size_bytes": NR,
            "acquisition": NR,
            "container": NR,
        },
        "runs": NR,
        "inputs": copy.deepcopy(given),
        "observations": [],
        "findings": [],
        "decision": {"decision_version": NR},
        "pins": {
            "policy": policy_pin(version),
            "rulepacks": NR,
            "bundled_rules_sha256": NR,
            "config": NR,
            "code": NR,
            "versions": NR,
        },
        "checks": dict(er.CHECKS_V1),
    }
    decision, findings, observations = er.replay(er.seal(draft), policy(version))
    draft.update(decision=decision, findings=findings, observations=observations)
    return er.seal(draft)


def _walk(document: Any, path: str) -> tuple:
    parts = path.split(".")
    for part in parts[:-1]:
        document = document[int(part)] if isinstance(document, list) else document[part]
    last = parts[-1]
    return document, (int(last) if isinstance(document, list) else last)


def altered(
    base: Dict[str, Any], changes: Sequence[tuple], *, reseal: bool
) -> tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """``base`` with each (path, value) set or deleted, and a list of what changed."""
    out = copy.deepcopy(base)
    log = []
    for path, value in changes:
        holder, key = _walk(out, path)
        before = holder[key] if (isinstance(holder, list) or key in holder) else None
        if callable(value):
            value = value(copy.deepcopy(before))
        if value is DELETE:
            del holder[key]
            log.append({"path": path, "from": before, "to": "(removed)"})
        else:
            holder[key] = value
            log.append({"path": path, "from": before, "to": value})
    return (er.seal(out) if reseal else out), log


# --- the cases ----------------------------------------------------------------------

CASE_BUILDERS: List[Callable[[], List[Dict[str, Any]]]] = []


def builds(fn: Callable[[], List[Dict[str, Any]]]) -> Callable[[], List[Dict[str, Any]]]:
    CASE_BUILDERS.append(fn)
    return fn


def agree(
    name: str,
    about: str,
    given: Dict[str, Any],
    *,
    version: str = "2",
    covers: Sequence[str] = (),
    record_version: str = "1.0",
    coordinator: Optional[str] = None,
    **extra: Any,
) -> Dict[str, Any]:
    rec = record(name, given, version, record_version=record_version, coordinator=coordinator)
    row = rec["decision"]["deciding_row"]
    return {
        "conformance_case": name,
        "about": about,
        "covers": sorted({c for c in covers if not c.startswith("row:")} | {f"row:{row}"}),
        **extra,
        "expect": {
            "result": "agree",
            "verdict": rec["decision"]["verdict"],
            "deciding_row": rec["decision"]["deciding_row"],
        },
        "evidence_record": rec,
    }


REASONS = ["Example gate reason one", "Example gate reason two", "Example gate reason three"]


def every_claim_inputs(version: str) -> Dict[str, Any]:
    """Inputs that fire every source and every derivation rule of a policy."""
    document = policy(version)
    conditions: Dict[str, Dict[str, List[str]]] = {}
    matches = []
    items = {
        "rule_id": lambda code: f"example.rule.{code}",
        "flow_rule_id": lambda code: f"example.flow.{code}",
        "code_text": lambda code: f"exampleCall_{code}()",
        "manifest": lambda code: f"example-permission-{code}",
        "listing": lambda code: f"example listing fact {code}",
    }
    for key, (_claim, _method, items_are) in sorted(document["sources"].items()):
        gate_id, code = key.split(".", 1)
        item = items[items_are](code)
        conditions.setdefault(gate_id, {})[code] = [item]
        if items_are == "rule_id":
            matches.append(match(item, 10, severity="ERROR"))
    for entry in document["claims"].values():
        if entry.get("derive"):
            gate_id, code = entry["derive"]["established_by"].split(".", 1)
            conditions.setdefault(gate_id, {})[code] = []
    gates = [
        gate(gate_id, triggered=True, reasons=[f"{r} ({gate_id})" for r in REASONS], conditions=c)
        for gate_id, c in sorted(conditions.items())
    ]
    rules = [
        rule("EXAMPLE_PACK::BLOCK", "BLOCK", finding="Example block rule finding"),
        rule(
            "EXAMPLE_PACK::REVIEW",
            "NEEDS_REVIEW",
            has_evidence=True,
            recommended_action="Example review rule action",
        ),
        rule(
            "EXAMPLE_PACK::ADVISORY",
            "NEEDS_REVIEW",
            advisory=True,
            explanation="Example advisory rule explanation",
        ),
        rule("EXAMPLE_PACK::PASS", "ALLOW", finding="Example passing rule"),
    ]
    matches += [
        match("example.unmapped.error", 20, severity="ERROR"),
        match("example.unmapped.warning", 21, severity="WARNING"),
    ]
    return inputs(gates=gates, rules=rules, matches=matches)


@builds
def rows() -> List[Dict[str, Any]]:
    concern = gate(
        "TOS_VIOLATION",
        triggered=True,
        reasons=REASONS,
        conditions={"restricted_permission": ["example-permission"]},
    )
    violation = rule("EXAMPLE_PACK::R1", "BLOCK", finding="Example rule blocks this extension")
    return [
        agree(
            "row-r1-organization-block",
            "An organisation blocklist entry decides before every table row.",
            inputs(gates=[concern], org_policy=org(block=[EXTENSION])),
            covers=["row:R1"],
        ),
        agree(
            "row-r1-block-before-exception",
            "An id in both organisation lists is blocked: R1 comes before R2.",
            inputs(org_policy=org(allow=[EXTENSION], block=[EXTENSION])),
            covers=["row:R1"],
        ),
        agree(
            "row-r2-organization-exception",
            "An organisation exception allows over a concern.",
            inputs(gates=[concern], org_policy=org(allow=[EXTENSION])),
            covers=["row:R2"],
        ),
        agree(
            "row-r2-exception-against-violation",
            "An organisation exception allows over a violation. Today's behavior, recorded.",
            inputs(rules=[violation], org_policy=org(allow=[EXTENSION])),
            covers=["row:R2", "adr0006:D4"],
            undecided=(
                "ADR 0006 decision D4 is open: whether an organisation exception may accept "
                "a violation. This case records what the table does today, not a decision."
            ),
        ),
        agree(
            "row-organization-lists-without-this-id",
            "Organisation lists that do not name this id change nothing.",
            inputs(
                gates=[concern], org_policy=org(allow=[OTHER_EXTENSION], block=[OTHER_EXTENSION])
            ),
            covers=["row:R4"],
        ),
        agree(
            "row-r3-rulepack-block",
            "A non-advisory rulepack block is a violation, worded by the rule's finding.",
            inputs(rules=[violation]),
            covers=["row:R3", "basis:declared", "grant"],
        ),
        agree(
            "row-r3-gate-violation",
            "A critical code pattern at a location is a violation by its grant, worded by "
            "the gate's first two reasons.",
            inputs(
                gates=[
                    gate(
                        "CRITICAL_SAST",
                        triggered=True,
                        reasons=REASONS,
                        conditions={"critical_match": ["example.rule.critical"]},
                    )
                ],
                matches=[match("example.rule.critical", 7, severity="ERROR")],
            ),
            covers=["row:R3", "basis:static_indicator", "grant"],
        ),
        agree(
            "row-r4-concern",
            "A restricted permission is a concern by its grant.",
            inputs(gates=[concern]),
            covers=["row:R4", "basis:declared", "grant"],
        ),
        agree(
            "row-r4-untriggered-gate",
            "A gate that did not fire still gives its conditions; its reasons are not used, "
            "so the table's own reason is given.",
            inputs(
                gates=[
                    gate(
                        "TOS_VIOLATION",
                        reasons=REASONS,
                        conditions={"restricted_permission": ["example-permission"]},
                    )
                ]
            ),
            covers=["row:R4"],
        ),
        agree(
            "row-r5-coverage-partial",
            "Nothing above a note, and part of the code was not analyzed.",
            inputs(gaps=["Example gap: 2 of 3 code units were not analyzed"]),
            covers=["row:R5", "coverage:partial"],
        ),
        agree(
            "row-r5-nothing-analyzed",
            "No code analysis ran at all: coverage none.",
            inputs(gaps=["Example gap: code analysis did not run"], analyzed=False),
            covers=["row:R5", "coverage:none"],
        ),
        agree(
            "row-r6-pass",
            "Nothing found and full coverage.",
            inputs(),
            covers=["row:R6", "coverage:complete"],
        ),
        agree(
            "row-r6-notes-only",
            "Findings that reach only a note allow.",
            inputs(
                gates=[
                    gate(
                        "SENSITIVE_EXFIL",
                        triggered=True,
                        reasons=REASONS,
                        conditions={"network_permission": ["example-host-permission"]},
                    )
                ]
            ),
            covers=["row:R6", "level:note"],
        ),
        agree(
            "row-r3-before-coverage",
            "Coverage is checked after levels, so a gap never hides a violation.",
            inputs(rules=[violation], gaps=["Example gap"]),
            covers=["row:R3", "coverage:partial"],
        ),
        agree(
            "coverage-gaps-deduplicated",
            "Empty gaps are dropped and repeated ones given once, in their first order.",
            inputs(gaps=["Example gap B", "", "Example gap A", "Example gap B"]),
            covers=["row:R5", "coverage:partial"],
        ),
    ]


@builds
def bases() -> List[Dict[str, Any]]:
    flows = gate(
        "PURPOSE_MISMATCH",
        triggered=True,
        reasons=REASONS,
        conditions={
            "data_sent": ["example.flow.sent"],
            "data_relayed": ["example.flow.relayed"],
        },
    )
    return [
        agree(
            "basis-static-flow-report-only",
            "A traced flow is static_flow evidence. Under policy 2 its claims are report-only: "
            "recorded with level none and counted by no assessment.",
            inputs(gates=[flows]),
            covers=["basis:static_flow", "report_only"],
        ),
        agree(
            "basis-static-flow-counted",
            "Under policy 3 the same traced flows are counted: a high-impact claim on "
            "static_flow evidence is a concern, so the scan needs review.",
            inputs(gates=[flows]),
            version="3",
            covers=["basis:static_flow", "policy:3", "row:R4"],
        ),
        agree(
            "basis-derived-weakest-behavioral",
            "A derived finding takes the weakest behavioral basis of its inputs: a declared "
            "permission and a located code pattern give static_indicator.",
            inputs(
                gates=[
                    gate(
                        "TOS_VIOLATION",
                        triggered=True,
                        reasons=REASONS,
                        conditions={
                            "restricted_permission": ["example-permission"],
                            "restricted_capability_code": ["example.rule.capability"],
                            "restricted_capability_in_use": [],
                        },
                    )
                ],
                matches=[match("example.rule.capability", 3)],
            ),
            covers=["basis:static_indicator", "derived"],
        ),
        agree(
            "basis-derived-declared-only",
            "A derived finding from declared inputs alone is declared, and its grant applies "
            "from declared.",
            inputs(
                gates=[
                    gate(
                        "TOS_VIOLATION",
                        triggered=True,
                        reasons=REASONS,
                        conditions={
                            "restricted_permission": ["example-permission"],
                            "open_external_connect": ["example-connect"],
                            "privileged_bridge": [],
                        },
                    )
                ]
            ),
            covers=["basis:declared", "derived", "grant"],
        ),
    ]


@builds
def registry() -> List[Dict[str, Any]]:
    return [
        agree(
            f"registry-every-claim-policy-{v}",
            f"Every source and every derivation rule of policy {v} fires once, so every claim "
            "it registers is derived.",
            every_claim_inputs(v),
            version=v,
            covers=["registry", f"policy:{v}"],
        )
        for v in POLICY_VERSIONS
    ]


@builds
def table_rules() -> List[Dict[str, Any]]:
    many = [match("example.rule.domain", line) for line in range(1, 41)]
    many += [match("example.rule.domain", 5) for _ in range(10)]
    return [
        agree(
            "unmapped-code-matches",
            "Code matches no gate used are unclassified findings, by severity: error-level "
            "ones are a concern, the rest a note. The reason counts the matches.",
            inputs(
                matches=[
                    match("example.unmapped.one", 1, severity="ERROR"),
                    match("example.unmapped.one", 2, severity="ERROR"),
                    match("example.unmapped.two", 3, severity="critical"),
                    match("example.unmapped.three", 4, severity="WARNING"),
                    match("example.unmapped.four", 5, severity=None),
                    match("example.unmapped.five", None, path=None, severity="INFO"),
                ]
            ),
            covers=["adr0006:7.4", "row:R4"],
        ),
        agree(
            "unmapped-one-code-match",
            "One unclassified error-level match: the reason is in the singular.",
            inputs(matches=[match("example.unmapped.one", 9, severity="ERROR")]),
            covers=["adr0006:7.4", "row:R4"],
        ),
        agree(
            "consumed-code-match",
            "A code match a gate condition names is that gate's evidence, at every location "
            "it was found, and not an unclassified finding.",
            inputs(
                gates=[
                    gate(
                        "PURPOSE_MISMATCH",
                        triggered=True,
                        reasons=REASONS,
                        conditions={"unusual_domain": ["example.rule.domain"]},
                    )
                ],
                matches=[
                    match("example.rule.domain", 4),
                    match("example.rule.domain", 8),
                    match("example.rule.domain", None),
                ],
            ),
            covers=["row:R4"],
        ),
        agree(
            "repeated-observation",
            "One rule matched at 40 places, ten times at one of them: one finding at the "
            "level of one match. Repetition does not raise a level.",
            inputs(
                gates=[
                    gate(
                        "PURPOSE_MISMATCH",
                        triggered=True,
                        reasons=REASONS,
                        conditions={"unusual_domain": ["example.rule.domain"]},
                    )
                ],
                matches=many,
            ),
            covers=["adr0006:10", "row:R4"],
        ),
        agree(
            "derived-finding",
            "Key capture and a network send with the rule that ties them give two derived "
            "findings, one with its qualifier.",
            inputs(
                gates=[
                    gate(
                        "PURPOSE_MISMATCH",
                        triggered=True,
                        reasons=REASONS,
                        conditions={
                            "key_capture": ["example.rule.keys"],
                            "network_send": ["example.rule.send"],
                            "keys_sent": [],
                            "keys_with_send": [],
                        },
                    )
                ],
                matches=[match("example.rule.keys", 1), match("example.rule.send", 2)],
            ),
            covers=["derived", "row:R3"],
        ),
        agree(
            "derived-any-of",
            "A derivation with alternatives needs one of them.",
            inputs(
                gates=[
                    gate(
                        "TOS_VIOLATION",
                        triggered=True,
                        reasons=REASONS,
                        conditions={
                            "protected_service_access": ["example-service-host"],
                            "protected_service_code": ["exampleServiceCall()"],
                            "protected_service_automation": [],
                        },
                    )
                ]
            ),
            covers=["derived", "row:R3"],
        ),
        agree(
            "derived-any-of-missing",
            "A derivation with alternatives and none of them present derives nothing.",
            inputs(
                gates=[
                    gate(
                        "TOS_VIOLATION",
                        triggered=True,
                        reasons=REASONS,
                        conditions={
                            "protected_service_access": ["example-service-host"],
                            "protected_service_automation": [],
                        },
                    )
                ]
            ),
            covers=["derived", "row:R4"],
        ),
        agree(
            "derived-rule-not-fired",
            "Inputs of a derivation without the rule that ties them derive nothing.",
            inputs(
                gates=[
                    gate(
                        "PURPOSE_MISMATCH",
                        triggered=True,
                        reasons=REASONS,
                        conditions={
                            "key_capture": ["example.rule.keys"],
                            "network_send": ["example.rule.send"],
                        },
                    )
                ],
                matches=[match("example.rule.keys", 1), match("example.rule.send", 2)],
            ),
            covers=["derived", "row:R6"],
        ),
        agree(
            "subject-not-recorded",
            "A decision about no recorded subject: observation ids hash a null subject.",
            inputs(
                gates=[
                    gate(
                        "TOS_VIOLATION",
                        triggered=True,
                        reasons=REASONS,
                        conditions={"restricted_permission": ["example-permission"]},
                    )
                ],
                subject_id=None,
            ),
            covers=["row:R4"],
        ),
        agree(
            "text-outside-ascii",
            "Items and reasons with quotes, a backslash, control characters, accents, a line "
            "separator, a character outside the basic plane and DEL: ids hash the escaped "
            "form, and the reasons keep the text as it was given.",
            inputs(
                gates=[
                    gate(
                        "TOS_VIOLATION",
                        triggered=True,
                        reasons=[
                            'Ex\u00e9mple "reason" \\ \u2713 \U0001f6e1 \u007f\ttab',
                            "Second\u2028line \u00fc",
                            "Third reason, not used",
                        ],
                        conditions={"restricted_permission": ['perm\u00efssion "x" \\ \u2028']},
                    ),
                    gate(
                        "SENSITIVE_EXFIL",
                        triggered=True,
                        reasons=REASONS,
                        conditions={
                            "no_privacy_policy": ['Pol\u00edtica: "none" \\ \n\u2603 \U0001f600'],
                            "network_permission": ["https://\u00e9xample.test/*"],
                        },
                    ),
                ],
                rules=[
                    rule(
                        "EXAMPLE_PACK::\u00c9",
                        "NEEDS_REVIEW",
                        finding="R\u00e8gle \u2192 review \U0001f50d",
                    )
                ],
            ),
            covers=["encoding"],
        ),
    ]


@builds
def policies() -> List[Dict[str, Any]]:
    keys = gate(
        "PURPOSE_MISMATCH",
        triggered=True,
        reasons=REASONS,
        conditions={"key_capture": ["example.rule.keys"]},
    )
    common = gate(
        "PURPOSE_MISMATCH",
        triggered=True,
        reasons=REASONS,
        conditions={"common_capability": ["example.rule.common"]},
    )
    return [
        agree(
            f"policy-{v}-key-capture",
            f"Key capture alone under policy {v}.",
            inputs(gates=[keys], matches=[match("example.rule.keys", 1)]),
            version=v,
            covers=[f"policy:{v}"],
        )
        for v in POLICY_VERSIONS
    ] + [
        agree(
            f"policy-{v}-common-capability",
            f"A sensitive common capability at a location under policy {v}.",
            inputs(gates=[common], matches=[match("example.rule.common", 1)]),
            version=v,
            covers=[f"policy:{v}", "grant"],
        )
        for v in POLICY_VERSIONS
    ]


MONOTONIC_STEPS = [
    ("nothing", {}),
    (
        "a note",
        {
            "gates": [
                gate(
                    "SENSITIVE_EXFIL",
                    triggered=True,
                    reasons=REASONS,
                    conditions={"network_permission": ["example-host-permission"]},
                )
            ]
        },
    ),
    ("a coverage gap", {"gaps": ["Example gap"]}),
    ("a concern", {"matches": [match("example.unmapped.one", 1, severity="ERROR")]}),
    ("a violation", {"rules": [rule("EXAMPLE_PACK::R1", "BLOCK", finding="Example block")]}),
]


@builds
def monotonic() -> List[Dict[str, Any]]:
    out = []
    given: Dict[str, Any] = {}
    for step, (what, adds) in enumerate(MONOTONIC_STEPS, start=1):
        for key, value in adds.items():
            given[key] = list(given.get(key, [])) + list(value)
        out.append(
            agree(
                f"monotonic-{step}",
                f"Step {step} adds {what} to the step before.",
                inputs(**copy.deepcopy(given)),
                covers=["monotonicity"],
                family={"name": "monotonic", "step": step},
            )
        )
    return out


def _negative(
    name: str,
    about: str,
    base: Dict[str, Any],
    changes: Sequence[tuple],
    *,
    reseal: bool,
    expect: Dict[str, Any],
    covers: Sequence[str],
) -> Dict[str, Any]:
    rec, log = altered(base, changes, reseal=reseal)
    return {
        "conformance_case": name,
        "about": about,
        "covers": list(covers),
        "altered": log,
        "resealed": reseal,
        "expect": expect,
        "evidence_record": rec,
    }


@builds
def negatives() -> List[Dict[str, Any]]:
    base = record(
        "altered-base",
        inputs(
            gates=[
                gate(
                    "TOS_VIOLATION",
                    triggered=True,
                    reasons=REASONS,
                    conditions={"restricted_permission": ["example-permission"]},
                )
            ],
            rules=[
                rule(
                    "EXAMPLE_PACK::R2",
                    "NEEDS_REVIEW",
                    has_evidence=True,
                    finding="Example review finding",
                )
            ],
            matches=[match("example.unmapped.one", 3, severity="ERROR")],
        ),
    )
    reasons = base["decision"]["reasons"]
    finding = base["findings"][0]
    observation = base["observations"][0]
    governance = [a["dimension"] for a in base["decision"]["assessments"]].index("governance")

    def disagree(name, about, changes, paths, covers):
        return _negative(
            name,
            about,
            base,
            changes,
            reseal=True,
            expect={"result": "disagree", "differences": paths},
            covers=covers,
        )

    def refused(name, about, changes, code, covers, *, reseal=True, on=None):
        return _negative(
            name,
            about,
            on or base,
            changes,
            reseal=reseal,
            expect={"result": "refused", "refusal": code},
            covers=covers,
        )

    version_0 = er.read(
        {
            "governance_bundle": {
                "facts": {"artifact_hash": SUBJECT},
                "scoring_v2": {
                    "gate_results": [
                        {
                            "gate_id": "TOS_VIOLATION",
                            "decision": "BLOCK",
                            "triggered": True,
                            "reasons": REASONS,
                        }
                    ],
                    "coverage_review_reasons": [],
                    "insufficient_data": False,
                },
                "rule_results": {"scan_id": "conformance-version-0", "rule_results": []},
                "signal_pack": {"extension_id": EXTENSION, "sast": {"deduped_findings": []}},
                "decision": {
                    "final_verdict": "NEEDS_REVIEW",
                    "final_authority": "table_concern",
                    "deciding_row": "R4",
                    "policy_version": policy_pin("0")["version"],
                    "final_reasons": REASONS[:2],
                },
            }
        }
    )
    return [
        disagree(
            "altered-verdict",
            "The verdict was changed and the record hashed again.",
            [("decision.verdict", "ALLOW")],
            ["decision.verdict"],
            ["altered:verdict"],
        ),
        disagree(
            "altered-deciding-row",
            "The deciding row was changed.",
            [("decision.deciding_row", "R5")],
            ["decision.deciding_row"],
            ["altered:deciding_row"],
        ),
        disagree(
            "altered-reasons-order",
            "Two reasons were swapped.",
            [("decision.reasons", list(reversed(reasons)))],
            [f"decision.reasons[{i}]" for i in range(len(reasons))],
            ["altered:reasons"],
        ),
        disagree(
            "altered-reason-text",
            "One reason was reworded.",
            [("decision.reasons.0", "Example reworded reason")],
            ["decision.reasons[0]"],
            ["altered:reasons"],
        ),
        disagree(
            "altered-reason-removed",
            "The last reason was removed.",
            [("decision.reasons", reasons[:-1])],
            ["decision.reasons.length"],
            ["altered:reasons"],
        ),
        disagree(
            "altered-assessment",
            "An assessment names another deciding finding.",
            [(f"decision.assessments.{governance}.deciding", ["example#00000000"])],
            ["decision.assessments[governance]"],
            ["altered:assessments"],
        ),
        disagree(
            "altered-finding-level",
            "A finding's counted level was changed.",
            [("findings.0.level", "violation")],
            [f"findings[{finding['id']}]"],
            ["altered:findings"],
        ),
        disagree(
            "altered-finding-removed",
            "A finding was removed.",
            [("findings", base["findings"][1:])],
            [f"findings[{finding['id']}]"],
            ["altered:findings"],
        ),
        disagree(
            "altered-observation",
            "An observation's locator was changed.",
            [("observations.0.locator", "src/elsewhere.js:1")],
            [f"observations[{observation['id']}]"],
            ["altered:observations"],
        ),
        disagree(
            "altered-policy-version",
            "The decision names another policy version.",
            [("decision.policy_version", "2+000000000000")],
            ["decision.policy_version"],
            ["altered:policy_version"],
        ),
        refused(
            "refused-content-hash",
            "The verdict was changed and the hashes were not.",
            [("decision.verdict", "ALLOW")],
            "content_hash",
            ["hashes"],
            reseal=False,
        ),
        refused(
            "refused-record-hash",
            "Only the scan time was changed, which the content hash "
            "leaves out and the record hash covers.",
            [("scan.as_of", "2026-01-02T00:00:00+00:00")],
            "record_hash",
            ["hashes"],
            reseal=False,
        ),
        refused(
            "refused-hashes-form",
            "The hashes carry a field version 1 does not state.",
            [("hashes", lambda h: {**h, "note": "extra"})],
            "hashes_form",
            ["hashes"],
            reseal=False,
        ),
        refused(
            "refused-policy-hash",
            "The record pins another policy document's hash.",
            [("pins.policy.sha256", "0" * 64)],
            "policy_hash",
            ["policy"],
        ),
        refused(
            "refused-policy-version-text",
            "The pinned version names another document.",
            [("pins.policy.version", "2+000000000000")],
            "policy_hash",
            ["policy"],
        ),
        refused(
            "refused-policy-file",
            "The record pins another policy file.",
            [("pins.policy.file_sha256", "0" * 64)],
            "policy_file",
            ["policy"],
        ),
        refused(
            "refused-unsupported-policy",
            "The record pins a policy version this verifier " "does not have.",
            [("pins.policy.version", "4+000000000000")],
            "unsupported_policy",
            ["policy"],
        ),
        refused(
            "refused-unknown-record-version",
            "A record version this verifier does not read.",
            [("record_version", "2.0")],
            "unknown_version",
            ["version"],
        ),
        refused(
            "refused-version-0",
            "A scan stored before version 1, as the reader presents "
            "it: the gate conditions were not recorded.",
            [],
            "version_0",
            ["version"],
            reseal=False,
            on=version_0,
        ),
        refused(
            "refused-not-a-record",
            "Another kind of document.",
            [("record_kind", "example.other_document")],
            "not_a_record",
            ["version"],
        ),
        refused(
            "refused-missing-part",
            "The observations were removed.",
            [("observations", DELETE)],
            "incomplete",
            ["inputs"],
        ),
        refused(
            "refused-missing-inputs",
            "The gate results were removed from the inputs.",
            [("inputs.gates", DELETE)],
            "inputs",
            ["inputs"],
        ),
        refused(
            "refused-malformed-inputs",
            "A gate's conditions are a list.",
            [("inputs.gates.0.conditions", ["example"])],
            "inputs",
            ["inputs"],
        ),
        refused(
            "refused-subject-mismatch",
            "The decision is about other bytes than the subject.",
            [("subject.id", "sha256:" + "1" * 64)],
            "subject_mismatch",
            ["subject"],
        ),
        refused(
            "refused-no-canonical-form",
            "A number that is not whole: the record has no " "canonical form.",
            [("subject.size_bytes", 1.5)],
            "no_canonical_form",
            ["hashes"],
            reseal=False,
        ),
    ]


@builds
def version_1_1() -> List[Dict[str, Any]]:
    """Version 1.1: the scan part names the path that wrote the record (ADR 0007 §4.7)."""
    given = inputs(
        gates=[
            gate(
                "TOS_VIOLATION",
                triggered=True,
                reasons=REASONS,
                conditions={"restricted_permission": ["example-permission"]},
            )
        ],
    )
    named = [
        agree(
            f"version-1-1-{coordinator}",
            f"A version 1.1 record written by the {coordinator} path.",
            given,
            record_version="1.1",
            coordinator=coordinator,
            covers=["version", "coordinator"],
        )
        for coordinator in er.COORDINATORS
    ]
    base = named[0]["evidence_record"]
    return named + [
        _negative(
            name,
            about,
            base,
            changes,
            reseal=True,
            expect={"result": "refused", "refusal": "coordinator"},
            covers=["version", "coordinator"],
        )
        for name, about, changes in (
            (
                "refused-coordinator-missing",
                "A version 1.1 record that does not name the path that wrote it.",
                [("scan.coordinator", DELETE)],
            ),
            (
                "refused-coordinator-unknown",
                "A version 1.1 record that names a path other than langgraph or typed.",
                [("scan.coordinator", "example-path")],
            ),
        )
    ]


def grade_case(version: str) -> Dict[str, Any]:
    document = policy(version)
    claims = sorted(document["claims"]) + [
        f"rulepack.{name}:EXAMPLE_PACK::R1" for name in sorted(document["rulepack"])
    ]
    grades = []
    for claim in claims:
        for basis in decision_table.BASES + ("asserted",):
            level, granted = decision_table.grade(claim, basis, document)
            grades.append(
                {
                    "claim": claim,
                    "basis": basis,
                    "level": level,
                    "grant": granted,
                    "counted": decision_table.decided_level(claim, basis, document),
                }
            )
    return {
        "conformance_case": f"grades-policy-{version}",
        "about": f"Every grading cell of policy {version}, the cap on asserted evidence, and "
        "every claim's grade at every basis.",
        "covers": ["grading", f"policy:{version}"],
        "kind": "grades",
        "policy": policy_pin(version),
        "cells": [
            {"impact": impact, "basis": basis, "level": row[basis]}
            for impact, row in sorted(document["grading"].items())
            for basis in decision_table.BASES
        ],
        "asserted_max": document["asserted_max"],
        "grades": grades,
    }


@builds
def grade_cases() -> List[Dict[str, Any]]:
    return [grade_case(v) for v in POLICY_VERSIONS]


VERDICT_ORDER = ("ALLOW", "NEEDS_REVIEW", "BLOCK")

# One more input of each kind. Added to a case, none may lower its verdict.
ADDITIONS = [
    (
        "error-level code match",
        {"code_matches": [match("example.extra.error", 99, severity="ERROR")]},
    ),
    ("warning-level code match", {"code_matches": [match("example.extra.warning", 98)]}),
    (
        "rulepack block",
        {"rules": [rule("EXAMPLE_PACK::EXTRA_BLOCK", "BLOCK", finding="Extra block")]},
    ),
    (
        "rulepack review with evidence",
        {"rules": [rule("EXAMPLE_PACK::EXTRA_REVIEW", "NEEDS_REVIEW", has_evidence=True)]},
    ),
    (
        "advisory rule",
        {"rules": [rule("EXAMPLE_PACK::EXTRA_ADVISORY", "NEEDS_REVIEW", advisory=True)]},
    ),
    (
        "declared restricted permission",
        {
            "gates": [
                gate("TOS_VIOLATION", conditions={"restricted_permission": ["extra-permission"]})
            ]
        },
    ),
    ("coverage gap", {"gaps": ["Extra example gap"]}),
]


def with_addition(given: Dict[str, Any], adds: Dict[str, Any]) -> Dict[str, Any]:
    """``given`` with the inputs in ``adds``. A gate already listed gains the new
    conditions, so no gate is listed twice."""
    out = copy.deepcopy(given)
    for new in adds.get("gates", []):
        same = [g for g in out["gates"] if g["gate_id"] == new["gate_id"]]
        if same:
            for code, items in new["conditions"].items():
                have = same[0]["conditions"].get(code, [])
                same[0]["conditions"][code] = sorted(set(have) | set(items))
        else:
            out["gates"] = sorted(out["gates"] + [copy.deepcopy(new)], key=lambda g: g["gate_id"])
    out["rules"] = sorted(out["rules"] + adds.get("rules", []), key=lambda r: r["rule_id"])
    out["code_matches"] = sorted(
        out["code_matches"] + adds.get("code_matches", []),
        key=er._match_order,  # pylint: disable=protected-access
    )
    out["coverage"]["gaps"] = out["coverage"]["gaps"] + list(adds.get("gaps", []))
    return out


def additions_case(cases: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    results = []
    for name, case in sorted(cases.items()):
        if case.get("kind") == "grades" or case["expect"]["result"] != "agree":
            continue
        given = case["evidence_record"]["inputs"]
        if given["org_policy"] is not None:
            continue
        version = case["evidence_record"]["pins"]["policy"]["version"].split("+", 1)[0]
        for what, adds in ADDITIONS:
            decided = record("addition", with_addition(given, adds), version)["decision"]
            results.append(
                {
                    "case": name,
                    "addition": what,
                    "verdict": decided["verdict"],
                    "deciding_row": decided["deciding_row"],
                }
            )
    return {
        "conformance_case": "monotonic-additions",
        "about": "Each addition is applied in turn to each agreeing case without an "
        "organisation policy. No addition may lower the case's verdict; each result is "
        "what today's table decides.",
        "covers": ["monotonicity"],
        "kind": "additions",
        "additions": [{"name": what, "adds": adds} for what, adds in ADDITIONS],
        "results": results,
    }


def build() -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for builder in CASE_BUILDERS:
        for case in builder():
            name = case["conformance_case"]
            if name in out:
                raise ValueError(f"two cases are named {name}")
            out[name] = case
    additions = additions_case(out)
    out[additions["conformance_case"]] = additions
    return out


def text(case: Dict[str, Any]) -> str:
    return json.dumps(case, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", maxsplit=1)[0])
    parser.add_argument("--check", action="store_true", help="compare, write nothing")
    args = parser.parse_args(argv)
    cases = build()
    stored = {p.stem: p for p in CASES.glob("*.json")}
    stale = sorted(
        name
        for name, case in cases.items()
        if name not in stored or stored[name].read_text(encoding="utf-8") != text(case)
    ) + sorted(set(stored) - set(cases))
    if args.check:
        for name in stale:
            print(f"out of date: {name}")
        return 1 if stale else 0
    CASES.mkdir(exist_ok=True)
    for name in set(stored) - set(cases):
        stored[name].unlink()
    for name, case in cases.items():
        (CASES / f"{name}.json").write_text(text(case), encoding="utf-8")
    print(f"{len(cases)} cases, {len(stale)} rewritten")
    return 0


if __name__ == "__main__":
    sys.exit(main())
