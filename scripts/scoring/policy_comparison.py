"""Compare decision policies on frozen evidence bundles.

Phase 3 of the decision-table migration (docs/scoring/decision-table-migration.md
section 5, ADR 0003 amendment 1 section A2). Every policy decides the same
saved evidence; nothing is scanned and no live policy changes.

    python scripts/scoring/policy_comparison.py <bundle_dir>... \\
        [--answer-key answer-key.csv] [--report out.json] [--markdown out.md]

Policies:

    current                       the live verdict, as replayed
    table_residual_a              decision table, policy version 0
    table_residual_b              the same, any unclassified bundled-rule match is a concern
    table_no_declared_grants      the same as A, no grant applies to a declared-only finding
    table_common_capability_note  the same as A, "sensitive common capability" is a note

The report gives verdict changes against `current`, each with what drove it;
which claims decide reviews and blocks, alone and jointly; the share of decisions
that rest on grants; and, when an answer key is given, policy agreement with
the owner's expected verdicts. Agreement with an answer key is not accuracy:
there are no independent labels, so accuracy is "not measured".

A policy that turns a current BLOCK or review into ALLOW for a package the
owner has not accepted is marked out (ADR 0005 section 2.3).
"""

from __future__ import annotations

import argparse
import copy
import csv
import json
import math
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

sys.path.insert(0, str(Path(__file__).resolve().parent))

import evidence_bundles as eb  # noqa: E402  pylint: disable=wrong-import-position

REPORT_FORMAT = 1
VERDICTS = ("ALLOW", "NEEDS_REVIEW", "BLOCK")
STRICTNESS = {verdict: rank for rank, verdict in enumerate(VERDICTS)}
BASELINE = "table_residual_a"


# --- the candidate policies --------------------------------------------------


def _residual_b(policy: Dict[str, Any]) -> None:
    policy["claims"]["unclassified_code_finding.warning"]["impact"] = "high"


def _no_declared_grants(policy: Dict[str, Any]) -> None:
    entries = list(policy["claims"].values()) + list(policy["rulepack"].values())
    for entry in entries:
        if entry.get("grant", {}).get("from") == "declared":
            entry["grant"]["from"] = "static_indicator"


def _common_capability_note(policy: Dict[str, Any]) -> None:
    # Policy version 1 already grades the claim as a note, so this is a no-op there.
    policy["claims"]["sensitive_common_capability"].pop("grant", None)


CANDIDATES = {
    BASELINE: ("", None, "The current policy document, with residual rule A."),
    "table_residual_b": (
        "residual-b",
        _residual_b,
        "Any unclassified bundled-rule match is a concern, at any severity.",
    ),
    "table_no_declared_grants": (
        "no-declared-grants",
        _no_declared_grants,
        "A grant applies only from a code indicator upward; declared-only findings keep "
        "their default level.",
    ),
    "table_common_capability_note": (
        "common-capability-note",
        _common_capability_note,
        "The grant on 'sensitive common capability' is removed; it is a note.",
    ),
}


def policies() -> Dict[str, Dict[str, Any]]:
    """Each candidate's policy document, valid under the policy validator."""
    from extension_shield.scoring import decision_table as dt

    out = {}
    for name, (version, change, _text) in CANDIDATES.items():
        if change is None:
            out[name] = dt.POLICY
            continue
        policy = copy.deepcopy(dt.POLICY)
        # A candidate is named after the document it changes: <version>-<change>.
        policy["version"] = f"{dt.POLICY['version']}-{version}"
        change(policy)
        problems = dt.validate_policy(policy)
        if problems:
            raise ValueError(f"{name}: {problems}")
        out[name] = policy
    return out


# --- one bundle ----------------------------------------------------------------


def claim_source(claim_id: str) -> str:
    """Which part of today's engine produces a claim: gate, rulepack or residual."""
    if claim_id.startswith("rulepack."):
        return "rulepack"
    if claim_id.startswith("unclassified_code_finding."):
        return "residual"
    return "gate"


def _claim(finding_id: str) -> str:
    return finding_id.rsplit("#", 1)[0]


# Store-listing values a rulepack condition can read (RulesEngine._build_eval_context).
LISTING_TERMS = (
    "extraction.",
    "declared_data_categories",
    "declared_purposes",
    "declared_third_parties",
    "privacy_policy_url",
)
LISTING_CLAIMS = {"no_privacy_policy"}


def listing_rules() -> Set[str]:
    """Rulepack rules whose condition reads the store listing."""
    import yaml

    import extension_shield.governance as governance

    out = set()
    for path in sorted((Path(governance.__file__).parent / "rulepacks").glob("*.yaml")):
        pack = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for rule in pack.get("rules") or []:
            if any(term in (rule.get("condition") or "") for term in LISTING_TERMS):
                out.add(rule["rule_id"])
    return out


def rests_on_listing(claim: str, graded: Dict[str, Any], rules: Set[str]) -> bool:
    """A claim that would not hold without a fact taken from the store listing."""
    if claim in LISTING_CLAIMS or LISTING_CLAIMS & set(graded["derived_from"]):
        return True
    return claim.startswith("rulepack.") and claim.split(":", 1)[1] in rules


def decide_all(record: Dict[str, Any], candidates: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """The live decision and every candidate's decision for one bundle."""
    from extension_shield.scoring import decision_table as dt

    evidence = eb.replay_evidence(record)
    replayed = eb.replay_record(record, evidence)
    live = replayed["decision"]
    coverage = evidence["coverage"]
    out: Dict[str, Any] = {
        "live_matches_bundle": not eb.compare(eb.stored_view(record), replayed),
        "cause": eb.live_cause(record["governance_bundle"].get("decision") or {}, replayed),
        "models": {
            "current": {
                "verdict": live["final_verdict"],
                "row": live["final_authority"],
                "deciding": [],
                "levels": {},
                "findings": {},
            }
        },
    }
    for name, policy in candidates.items():
        decision, findings, observations = dt.evaluate(
            extension_id=evidence["pack"].extension_id or "",
            gate_results=evidence["gates"],
            rule_results=evidence["rules"].rule_results,
            sast_findings=evidence["pack"].sast.deduped_findings,
            subject_id=evidence["subject_id"],
            coverage_gaps=list(coverage.gaps),
            analyzed=coverage.analyzed,
            policy=policy,
        )
        model = dt.summarize(decision, findings, observations, policy)
        level = {"R3": "violation", "R4": "concern"}.get(model["deciding_row"])
        deciding = sorted(
            {i for a in model["assessments"] if a["level"] == level for i in a["deciding"]}
        )
        by_id = {f["id"]: f for f in model["findings"]}
        out["models"][name] = {
            "verdict": model["verdict"],
            "row": model["deciding_row"],
            "policy_version": model["policy_version"],
            "deciding": deciding,
            "rests_on_grant": bool(deciding) and all(by_id[i]["grant"] for i in deciding),
            "levels": {a["dimension"]: a["level"] for a in model["assessments"]},
            "coverage": model["assessments"][0]["coverage"],
            "findings": {
                f["claim"]: {
                    "level": f["level"],
                    "basis": f["basis"],
                    "grant": f["grant"],
                    "derived_from": [_claim(i) for i in f["derived_from"]],
                }
                for f in model["findings"]
            },
        }
    return out


def driver(models: Dict[str, Any], name: str, cause: str) -> Dict[str, Any]:
    """Why a candidate's verdict differs from the live one.

    The baseline table reproduces the live verdict wherever a rule, gate or
    coverage decided it, so a candidate's change is explained by the claims it
    grades differently from the baseline. Where the baseline itself differs,
    the live verdict was decided by a threshold or the low-confidence rung.
    """
    base, model = models[BASELINE], models[name]
    # A regraded claim is decisive when it decided the baseline and no longer
    # does, or decides the candidate and did not before.
    decided = {_claim(i) for i in base["deciding"]} ^ {_claim(i) for i in model["deciding"]}
    changed = [
        {
            "claim": claim,
            "source": claim_source(claim),
            "basis": graded["basis"],
            "from": base["findings"][claim]["level"],
            "to": graded["level"],
            "decisive": claim in decided,
        }
        for claim, graded in sorted(model["findings"].items())
        if graded["level"] != base["findings"][claim]["level"]
    ]
    out: Dict[str, Any] = {
        "regraded": changed,
        "before": {"row": base["row"], "deciding": [_claim(i) for i in base["deciding"]]},
        "after": {"row": model["row"], "deciding": [_claim(i) for i in model["deciding"]]},
    }
    if base["verdict"] != models["current"]["verdict"]:
        out["live_decided_by"] = cause
    return out


# --- statistics ------------------------------------------------------------------


def wilson(successes: int, total: int, z: float = 1.959964) -> Optional[List[float]]:
    """95% Wilson score interval for a proportion; None when nothing was counted."""
    if total == 0:
        return None
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def share(successes: int, total: int) -> Dict[str, Any]:
    return {"count": successes, "of": total, "interval95": wilson(successes, total)}


def claim_breakdown(rows: List[Dict[str, Any]], policy: str = BASELINE) -> Dict[str, Any]:
    """Which claims decide the baseline's reviews and blocks, alone and with others.

    `allow_if_note` counts reviews a claim decides alone with complete coverage:
    the reviews that would become ALLOW if that one claim were graded a note.
    `by_source` groups each decision by where its deciding claims come from.
    """
    out: Dict[str, Any] = {}
    for row_id, label in (("R4", "reviews"), ("R3", "blocks")):
        decided = [r for r in rows if r["models"][policy]["row"] == row_id]
        claims: Dict[str, Dict[str, int]] = {}
        sources: Dict[str, int] = {}
        relax: Dict[str, int] = {"gate": 0, "rulepack": 0, "residual": 0}
        for r in decided:
            model = r["models"][policy]
            deciding = sorted({_claim(i) for i in model["deciding"]})
            kinds = sorted({claim_source(c) for c in deciding})
            sources["+".join(kinds)] = sources.get("+".join(kinds), 0) + 1
            complete = model["coverage"] == "complete"
            if len(kinds) == 1 and complete and row_id == "R4":
                relax[kinds[0]] += 1
            for claim in deciding:
                entry = claims.setdefault(
                    claim,
                    {"decides": 0, "alone": 0, "jointly": 0, "by_grant": 0, "allow_if_note": 0},
                )
                entry["decides"] += 1
                entry["alone" if len(deciding) == 1 else "jointly"] += 1
                entry["by_grant"] += bool(model["findings"][claim]["grant"])
                if len(deciding) == 1 and complete and row_id == "R4":
                    entry["allow_if_note"] += 1
        out[label] = {
            "decided": len(decided),
            "by_source": dict(sorted(sources.items())),
            "claims": dict(sorted(claims.items(), key=lambda kv: (-kv[1]["decides"], kv[0]))),
        }
        if row_id == "R4":
            out[label]["allow_if_every_claim_of_a_source_were_a_note"] = relax
    out["coverage_reviews"] = sum(r["models"][policy]["row"] == "R5" for r in rows)
    return out


def read_answer_key(path: Optional[Path]) -> Dict[str, Dict[str, str]]:
    """Owner expectations by package hash. Blank rows are skipped."""
    if path is None:
        return {}
    key = {}
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            expected = (row.get("expected_verdict") or "").strip().upper().replace(" ", "_")
            if not expected:
                continue
            if expected == "REVIEW":
                expected = "NEEDS_REVIEW"
            if expected not in VERDICTS:
                raise ValueError(f"answer key: unknown verdict {expected!r}")
            key[row["package_sha256"]] = {**row, "expected_verdict": expected}
    return key


# --- the report -------------------------------------------------------------------


def _bundle_rows(bundle_dir: Path, candidates: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = []
    for path in sorted(bundle_dir.glob("*.json.gz")):
        record = eb.read_gz_json(path)
        if not record.get("governance_bundle"):
            continue
        listing = record.get("listing") or {}
        manifest = record.get("manifest") or {}
        row = decide_all(record, candidates)
        row.update(
            set=bundle_dir.name,
            bundle=path.name,
            package_sha256=(record.get("package") or {}).get("sha256"),
            extension_id=record.get("extension_id"),
            title=listing.get("title") or manifest.get("name"),
            listing_version_differs=bool(
                listing.get("listed_version")
                and manifest.get("version")
                and listing["listed_version"] != manifest["version"]
            ),
        )
        rows.append(row)
    return rows


def _flip(row: Dict[str, Any], name: str, key: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
    current, model = row["models"]["current"], row["models"][name]
    relaxes = STRICTNESS[model["verdict"]] < STRICTNESS[current["verdict"]]
    expected = (key.get(row["package_sha256"]) or {}).get("expected_verdict")
    flip = {
        "set": row["set"],
        "package": row["package_sha256"][:12] if row["package_sha256"] else row["bundle"],
        "bundle": row["bundle"],
        "extension_id": row["extension_id"],
        "title": row["title"],
        "policy": name,
        "from": current["verdict"],
        "to": model["verdict"],
        "kind": "relaxes" if relaxes else "tightens",
        "levels_before": row["models"][BASELINE]["levels"],
        "levels_after": model["levels"],
        "driver": driver(row["models"], name, row["cause"]),
        "expected_verdict": expected,
    }
    if relaxes and model["verdict"] == "ALLOW":
        # ADR 0005 section 2.3: needs the owner's acceptance of this case.
        flip["accepted_by_owner"] = expected == "ALLOW"
    return flip


def compare_policies(
    bundle_dirs: Iterable[Path], answer_key: Optional[Path] = None
) -> Dict[str, Any]:
    """The phase 3 comparison. Deterministic for the same bundles, policies and key."""
    import logging

    from extension_shield.scoring import decision_table as dt

    logging.disable(logging.CRITICAL)
    candidates = policies()
    listing_dependent = listing_rules()
    key = read_answer_key(answer_key)
    names = ["current"] + list(candidates)
    attempts: List[str] = []
    sets: Dict[str, Any] = {}
    flips: List[Dict[str, Any]] = []
    threshold_only: List[Dict[str, Any]] = []
    cautions: List[Dict[str, Any]] = []
    all_rows: List[Dict[str, Any]] = []
    inputs: Dict[str, Any] = {}

    with eb.no_network(attempts):
        for bundle_dir in bundle_dirs:
            rows = _bundle_rows(bundle_dir, candidates)
            all_rows.extend(rows)
            manifest_file = bundle_dir / eb.MANIFEST_FILE
            inputs[bundle_dir.name] = {
                "bundles": len(rows),
                "manifest_sha256": (
                    eb.sha256_file(manifest_file) if manifest_file.exists() else None
                ),
                "files_verified": not eb.verify(bundle_dir) if manifest_file.exists() else None,
            }
            summary: Dict[str, Any] = {"decided": len(rows), "policies": {}}
            keyed = [r for r in rows if r["package_sha256"] in key]
            for name in names:
                verdicts = {v: 0 for v in VERDICTS}
                transitions: Dict[str, int] = {}
                changed = 0
                for r in rows:
                    verdict = r["models"][name]["verdict"]
                    verdicts[verdict] += 1
                    live = r["models"]["current"]["verdict"]
                    transitions[f"{live}->{verdict}"] = transitions.get(f"{live}->{verdict}", 0) + 1
                    if verdict != live:
                        changed += 1
                        flips.append(_flip(r, name, key))
                entry: Dict[str, Any] = {
                    "verdicts": verdicts,
                    "transitions": dict(sorted(transitions.items())),
                    "changed": share(changed, len(rows)),
                }
                if name != "current":
                    decided = [r for r in rows if r["models"][name]["verdict"] != "ALLOW"]
                    entry["rests_on_grant"] = share(
                        sum(r["models"][name]["rests_on_grant"] for r in decided), len(decided)
                    )
                if keyed:
                    agree = sum(
                        r["models"][name]["verdict"] == key[r["package_sha256"]]["expected_verdict"]
                        for r in keyed
                    )
                    entry["policy_agreement"] = share(agree, len(keyed))
                summary["policies"][name] = entry
            summary["baseline_claims"] = claim_breakdown(rows)
            sets[bundle_dir.name] = summary

    for r in all_rows:
        if r["cause"] in ("threshold", "low_confidence"):
            threshold_only.append(
                {
                    "set": r["set"],
                    "package": (r["package_sha256"] or r["bundle"])[:12],
                    "bundle": r["bundle"],
                    "live_decided_by": r["cause"],
                    "verdicts": {name: r["models"][name]["verdict"] for name in names},
                }
            )
        base = r["models"][BASELINE]
        listing_claims = [
            _claim(i)
            for i in base["deciding"]
            if rests_on_listing(_claim(i), base["findings"][_claim(i)], listing_dependent)
        ]
        if r["listing_version_differs"] and listing_claims:
            cautions.append(
                {
                    "set": r["set"],
                    "package": (r["package_sha256"] or r["bundle"])[:12],
                    "bundle": r["bundle"],
                    "deciding_claims_resting_on_a_listing_fact": listing_claims,
                    "decides_alone": len(base["deciding"]) == len(listing_claims),
                }
            )

    status = {}
    for name in candidates:
        unaccepted = [
            f for f in flips if f["policy"] == name and f.get("accepted_by_owner") is False
        ]
        status[name] = {
            "version": candidates[name]["version"],
            "sha256": dt.policy_sha256(candidates[name]),
            "change": CANDIDATES[name][2],
            "relaxes_to_allow": sum(
                f["policy"] == name and "accepted_by_owner" in f for f in flips
            ),
            "relaxes_to_allow_without_owner_acceptance": len(unaccepted),
            "status": "out" if unaccepted else "eligible",
        }

    report = {
        "report_format": REPORT_FORMAT,
        "inputs": {
            "sets": inputs,
            "policies": status,
            "answer_key": (
                {"sha256": eb.sha256_file(answer_key), "expectations": len(key)}
                if answer_key
                else None
            ),
            "src_tree": eb.source_description().get("src_tree"),
        },
        "criteria": {
            "live_reproduces_in_every_bundle": all(r["live_matches_bundle"] for r in all_rows),
            "every_change_has_a_driver": all(
                f["driver"]["regraded"] or f["driver"].get("live_decided_by") for f in flips
            ),
            "every_threshold_only_case_listed": len(threshold_only)
            == sum(r["cause"] in ("threshold", "low_confidence") for r in all_rows),
            "no_network": not attempts,
        },
        "accuracy_against_independent_labels": "not measured",
        "sets": sets,
        "changes": sorted(flips, key=lambda f: (f["policy"], f["set"], f["bundle"])),
        "threshold_only": threshold_only,
        "listing_version_cautions": cautions,
    }
    report["report_sha256"] = eb.sha256_bytes(eb.canonical(report))
    return report


# --- markdown ---------------------------------------------------------------------


def _pct(entry: Dict[str, Any]) -> str:
    if not entry["of"]:
        return "0 of 0"
    low, high = entry["interval95"]
    return f"{entry['count']} of {entry['of']} ({low:.0%} to {high:.0%})"


def markdown(report: Dict[str, Any]) -> str:
    """The committed diff record. Packages are named by hash prefix only."""
    lines: List[str] = []
    add = lines.append
    add("| Policy | Version | Change | Status |")
    add("|---|---|---|---|")
    for name, info in report["inputs"]["policies"].items():
        add(
            f"| `{name}` | `{info['version']}+{info['sha256'][:12]}` | {info['change']} | "
            f"{info['status']} |"
        )
    for set_name, summary in report["sets"].items():
        add("")
        add(f"### {set_name} ({summary['decided']} decided packages)")
        add("")
        keyed = "policy_agreement" in summary["policies"]["current"]
        add(
            "| Policy | BLOCK | Review | ALLOW | Changed from current | Rests only on grants |"
            + (" Agreement with owner key |" if keyed else "")
        )
        add("|---|---|---|---|---|---|" + ("---|" if keyed else ""))
        for name, entry in summary["policies"].items():
            v = entry["verdicts"]
            grant = _pct(entry["rests_on_grant"]) if "rests_on_grant" in entry else ""
            row = (
                f"| `{name}` | {v['BLOCK']} | {v['NEEDS_REVIEW']} | {v['ALLOW']} | "
                f"{_pct(entry['changed'])} | {grant} |"
            )
            if keyed:
                row += f" {_pct(entry['policy_agreement'])} |"
            add(row)
        for label in ("reviews", "blocks"):
            part = summary["baseline_claims"][label]
            if not part["decided"]:
                continue
            add("")
            sources = ", ".join(f"{k} {v}" for k, v in part["by_source"].items())
            add(f"Baseline {label}: {part['decided']}. Deciding claims by source: {sources}.")
            add("")
            add(
                "| Deciding claim | Decides | Alone | With others | By grant |"
                + (" ALLOW if a note |" if label == "reviews" else "")
            )
            add("|---|---|---|---|---|" + ("---|" if label == "reviews" else ""))
            for claim, c in part["claims"].items():
                row = (
                    f"| `{claim}` | {c['decides']} | {c['alone']} | {c['jointly']} | "
                    f"{c['by_grant']} |"
                )
                if label == "reviews":
                    row += f" {c['allow_if_note']} |"
                add(row)
            if label == "reviews":
                relax = part["allow_if_every_claim_of_a_source_were_a_note"]
                add("")
                add(
                    "Reviews that would become ALLOW if every claim of one source were a note: "
                    + ", ".join(f"{k} {v}" for k, v in relax.items())
                    + f". Reviews decided by coverage: {summary['baseline_claims']['coverage_reviews']}."
                )
    add("")
    add("### Verdict changes")
    add("")
    if not report["changes"]:
        add("None.")
    else:
        add("| Policy | Set | Package | From | To | Driver | Owner expects |")
        add("|---|---|---|---|---|---|---|")
        for f in report["changes"]:
            regraded = "; ".join(
                f"`{c['claim']}` ({c['basis']}) {c['from']} to {c['to']}"
                for c in f["driver"]["regraded"]
                if c["decisive"]
            )
            if f["driver"].get("live_decided_by"):
                regraded = (regraded + "; " if regraded else "") + (
                    f"live verdict decided by {f['driver']['live_decided_by']}"
                )
            after = f["driver"]["after"]
            now = f"now {after['row']}" + (
                f": {', '.join('`' + c + '`' for c in after['deciding'][:3])}"
                if after["deciding"]
                else ""
            )
            add(
                f"| `{f['policy']}` | {f['set']} | `{f['package']}` | {f['from']} | {f['to']} | "
                f"{regraded}; {now} | {f['expected_verdict'] or ''} |"
            )
    add("")
    add(
        f"Threshold-only or low-confidence live verdicts: {len(report['threshold_only'])}. "
        f"Decisions resting on a listing fact where the listing describes another version: "
        f"{len(report['listing_version_cautions'])}."
    )
    add("")
    add("Accuracy against independent labels: not measured.")
    add("")
    add(
        f"Report SHA-256 `{report['report_sha256']}`; source tree `{report['inputs']['src_tree']}`."
    )
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", maxsplit=1)[0])
    parser.add_argument("bundle_dirs", nargs="+", type=Path)
    parser.add_argument("--answer-key", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args(argv)
    report = compare_policies(args.bundle_dirs, args.answer_key)
    if args.report:
        args.report.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    if args.markdown:
        args.markdown.write_text(markdown(report), encoding="utf-8")
    # Results are read from the report files; only the checks are printed.
    print(json.dumps({"criteria": report["criteria"], "report_sha256": report["report_sha256"]}))
    return 0 if all(report["criteria"].values()) else 1


if __name__ == "__main__":
    sys.exit(main())
