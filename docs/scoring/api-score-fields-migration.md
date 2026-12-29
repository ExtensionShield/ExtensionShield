# Notice: numeric score fields are deprecated

Published 2026-12-10. Removal not before 2026-12-12 (owner decision D10 in the [migration plan](decision-table-migration.md); shortened on 2026-12-11 from 2026-12-17).

## Summary

ExtensionShield decides every verdict from its findings and its coverage, through the decision table (ADR 0006). The 0 to 100 scores and the risk levels derived from them remain in API responses only as a summary, and they will be removed. If you read a score or a risk level, switch to the verdict and the assessments now.

- **Deprecated from:** 2026-12-10.
- **Removal:** not before 2026-12-12 (moved forward on 2026-12-11 from 2026-12-17).
- **Removed** from 2026-12-12, in the releases named in this notice when they ship. Removing these fields changes no verdict.
- **Kept for now:** `overall_risk` and `risk_level` are deprecated but are not removed with the others. Installed copies of the ExtensionShield browser extension read them, and they stay until a release of the extension that reads `final_verdict` has reached its users.
- **Also kept for now:** the verdict copies in `scoring_v2`: `decision`, `reasons` and `decision_authority`. They repeat `final_verdict`, `final_reasons` and `final_authority`, and the same installed copies may read them. `scoring_v2.decision_reasons` is removed: it holds the score's own reasons, not `final_reasons`. Every other `scoring_v2` field is removed. On the enforcement bundle, `bundle.scoring_v2` is removed as a whole.
- **Risk level on new scans:** when the score is no longer computed, `overall_risk` and `risk_level` on reports scanned from then on follow the verdict: `ALLOW` is `low`, `NEEDS_REVIEW` is `medium`, `BLOCK` is `high`. Until then, an allowed report could read `none`, and a report under review could read `high`. Reports scanned earlier keep the level they were saved with.
- **Coverage reason on new scans** (added 2026-12-11): when the score is no longer computed, the reason "SAST coverage missing; score capped at 80" reads "SAST coverage missing; code was not analyzed" on reports scanned from then on. It names the same coverage gap and changes no verdict. Reports scanned earlier keep their saved text.

## Where to read the verdict

**`final_verdict` is the served decision**: `ALLOW`, `NEEDS_REVIEW` or `BLOCK`. Read it on every report. `final_authority` and `final_reasons` say what decided it and why. On the enforcement bundle the same decision is `verdict`.

**`decision_table` is optional.** Use its assessments to explain the decision only when `decision_table.authoritative` is `true` and `decision_table.verdict` matches `final_verdict`. Otherwise treat the assessments as unavailable, and do not derive them from anything else. Older reports have no `decision_table`; a fresh scan provides the assessments.

**`assessments` is on every report row**, list and detail: one entry per dimension with `dimension`, `level` and `coverage`, and no findings. It is present only when the decision table decided the served `final_verdict`; otherwise it is absent, never filled from a score. On a detail read it equals `decision_table.assessments[]` without `deciding` and `missing`.

## Older reports: `final_authority` changes

Reports saved before the current checks carry no assessments, and the decision table cannot decide them. They stay available until they are rescanned. From this release their decision no longer reads a score:

| Older report | `final_verdict` | `final_authority` | `final_reasons` |
|---|---|---|---|
| Blocked by a saved gate or rule | `BLOCK`, unchanged | `hard_gate` or `baseline_governance`, unchanged | unchanged |
| Anything else | `NEEDS_REVIEW`, unchanged | **`rescan_required`** (was `score_threshold`) | `"Rescan needed: …"` first, then the reasons served before |

- `score_threshold` is no longer served for these reports. If you match on it, also accept `rescan_required`.
- An older report is never `ALLOW`.
- Report rows (`GET /api/scan/results/{id}`, the list endpoints) also carry `"rescan_needed": true`. The enforcement bundle carries the same `verdict` and `bundle.decision.final_authority`.
- An ordinary scan request returns an older report as it is. A person can ask for a new scan of it with `"refresh_coverage": true`. That counts as one of their scans of the day.

## What to read instead

### The verdict and the risk level

| If you read | Read instead |
|---|---|
| `overall_security_score`, `scoring_v2.overall_score`, `report_view_model.scorecard.score` | `final_verdict` |
| `risk_level` and `overall_risk` (kept for now, see the summary), `scoring_v2.risk_level`, `report_view_model.scorecard.score_label`, and `report_view_model.raw.executive_summary.score`, `.score_label`, `.overall_security_score` and `.overall_risk_level` | `final_verdict`. When present, `decision_table.deciding_row` names the rule that decided it. |
| `scoring_v2.decision`, `.decision_reasons`, `.reasons`, `.decision_authority`, `.is_blocked`, `.needs_review` | `final_verdict`, `final_reasons`, `final_authority` |

### Security, privacy and governance

| If you read | Read instead |
|---|---|
| `security_score`, `privacy_score`, `governance_score` | `assessments[]` on any report row, or `decision_table.assessments[]` on a detail read: one entry per dimension with `level` (`none`, `note`, `concern`, `violation`) and `coverage` (`complete`, `partial`, `none`). See "Reading coverage". On `/api/history`, `security_score` holds the overall score; read `final_verdict` instead. |
| `scoring_v2.security_score`, `.privacy_score`, `.governance_score`, and `scoring_v2.security_layer`, `.privacy_layer`, `.governance_layer` with their `score`, `risk`, `risk_level`, `confidence` and `factors` | `decision_table.assessments[]` for the level and coverage, `decision_table.findings[]` for what was found |
| `risk_and_signals.risk`, `risk_and_signals.signals` (the security, privacy and governance scores) | `decision_table.assessments[]` and `decision_table.findings[]`. `risk_and_signals.total_findings` stays. |

### Reasons, confidence and coverage

| If you read | Read instead |
|---|---|
| `scoring_v2.explanation`, `report_view_model.highlights.why_this_score`, `report_view_model.raw.executive_summary.why_this_score`, `report_view_model.scorecard.one_liner` | `final_reasons`, and `decision_table.findings[]` for the evidence |
| `overall_confidence`, `scoring_v2.overall_confidence`, `report_view_model.scorecard.confidence` | Coverage: `code_coverage` and `decision_table.assessments[].coverage`. A confidence figure has no replacement, because the verdict does not use one. |
| `scoring_v2.coverage_cap_applied`, `.coverage_cap_reason`, `.coverage_review_reasons`, `.insufficient_data` | `code_coverage` (`status`, `code_files`, `unanalyzed_files`), `decision_table.assessments[].coverage` and `.missing`, and the top-level `insufficient_data`, which stays |
| `scoring_v2.gate_results`, `.hard_gates_triggered`, `.gate_reasons`, `.gate_penalty` | `decision_table.findings[]`: each finding names its claim, its level and its evidence basis. Findings are not listed by gate id. |
| `scoring_v2.scoring_version`, `.weights_version`, `.base_overall` | `governance_bundle.decision.decision_version` and `decision_table.policy_version` |
| `governance_bundle.decision.v2_decision`, `.v2_overall_score`, `.v2_hard_gates` | `governance_bundle.decision.final_verdict`, `.final_authority` and `.final_reasons`, and `decision_table.findings[]` |

`scoring_v2` here means the block wherever it is served: at the top of a report, under `summary`, and under `governance_bundle`.

### Scorecard details in `governance_bundle`

The older points scorecard is removed with the score. Its details in `governance_bundle` (on scan results and on the enforcement bundle) are removed too: reports scanned from that release on do not carry them, and reports scanned before it keep them until they are rescanned. They were added to this notice on 2026-12-11.

| If you read | Read instead |
|---|---|
| `governance_bundle.security_scorecard`, `governance_bundle.governance_scorecard` | `decision_table.assessments[]` and `decision_table.findings[]` |
| `governance_bundle.decision.security_score`, `.risk_level_from_scorecard` | `final_verdict`, and `decision_table.assessments[]` |
| `governance_bundle.decision.governance_verdict`, `.governance_confidence`, `.governance_recommendation`, `.blocking_factors`, `.warning_factors` | `governance_bundle.decision.final_verdict`, `.final_authority` and `.final_reasons`, and `decision_table.findings[]` |
| `governance_bundle.webstore_reputation_behavior` | `governance_bundle.signal_pack` (store statistics and reviews), shown as context only |

The top-level `governance_verdict` on a scan result is the served verdict and stays.

### Statistics (`GET /api/statistics`)

| If you read | Read instead |
|---|---|
| `avg_security_score` | No replacement. An average of a removed number has no verdict equivalent. |
| `high_risk_extensions`, `risk_distribution` (`high`, `medium`, `low`) | `verdict_counts` (`ALLOW`, `NEEDS_REVIEW`, `BLOCK`): reports counted by their served `final_verdict`. This is not a renamed copy: the risk levels came from the score, so a report counted as `high` may be `NEEDS_REVIEW` or `BLOCK`. |
| `total_scans`, `total_files_analyzed`, `total_vulnerabilities` | Unchanged |

`verdict_counts` counts the completed reports decided under the current decision version, whose stored verdict is the one served. Older reports are re-decided when read and are counted once rescanned. A verdict set by an organization's own policy is not counted. Today's figures count reports by scoring version instead, so the totals will differ.

### Enforcement bundle (`GET /api/scan/enforcement_bundle/{extension_id}`)

| If you read | Read instead |
|---|---|
| `bundle.scoring_v2` (the whole block) | `verdict` and `decision_table` at the top of the same response, and `bundle.decision` |
| `bundle.facts.security_findings.overall_security_score`, `.overall_risk_level` | `verdict`, and `decision_table.assessments[]` |

### PDF report (`GET /api/scan/report/{extension_id}`)

The risk level printed in the report comes from the score. It will show the verdict instead. No field changes.

## Not affected

These fields stay. Some have "risk" or "score" in their name but are not the score:

- Finding counts: `total_findings`, `total_risk_score` (a count of findings), `risk_distribution` on a scan result (findings by severity), and `high_risk_count`, `medium_risk_count`, `low_risk_count` on list rows.
- Analyzer output under `sast_results`, `permissions_analysis`, `webstore_analysis` and `governance_bundle.signal_pack`, including third-party reputation data under `signal_pack.chromestats`. A reputation rating is shown as context and never decides a verdict.

## Reading coverage

A score gave a number even when part of the extension was not analyzed. The assessments say so instead. `coverage` describes the code analysis. Partial coverage and no analysis are different, and should be handled differently:

| `coverage` | Meaning | How to read `level` |
|---|---|---|
| `complete` | The required checks completed. | `none` means nothing was found by those checks. |
| `partial` | Some required checks did not complete, or some code files were not analyzed or could not be confirmed as analyzed. | For code, `level` describes only what was analyzed. `none` means no findings in the analyzed files, not that the extension is clear. |
| `none` | The code was not analyzed for this dimension. | `none` says nothing about the code. |

Findings can also come from the manifest or the store listing, such as permissions or declared data use. Those findings count whatever the code coverage is. A dimension with `partial` or `none` coverage can still have a `note`, `concern` or `violation` from them.

An `ALLOW` from the scanner requires `complete` coverage on every dimension, and covers only the checks performed.

## Affected endpoints

- `GET /api/scan/results/{id}`
- `POST /api/scan/batch-results`
- `GET /api/recent`
- `GET /api/history` and `GET /api/history/private`
- `GET /api/statistics`
- `GET /api/scan/enforcement_bundle/{extension_id}`
- `GET /api/scan/report/{extension_id}` (PDF text only)

## How you will be told

1. **This notice.** Changes to the dates or the field list are added here.
2. **Response headers on the affected endpoints:**
   - `Deprecation: @1796860800` (2026-12-10, RFC 9745);
   - `Sunset: Sat, 12 Dec 2026 00:00:00 GMT` (RFC 8594; `Thu, 17 Dec 2026` until 2026-12-11);
   - `Link: <this notice>; rel="deprecation"`.

## Before and after

```jsonc
// today
{ "final_verdict": "NEEDS_REVIEW", "final_authority": "table_concern",
  "overall_security_score": 73, "risk_level": "medium",
  "decision_table": { "authoritative": true, "verdict": "NEEDS_REVIEW", "deciding_row": "R4",
    "assessments": [
      { "dimension": "security", "level": "note", "coverage": "complete" },
      { "dimension": "privacy", "level": "none", "coverage": "complete" },
      { "dimension": "governance", "level": "concern", "coverage": "complete" } ] } }

// after removal
{ "final_verdict": "NEEDS_REVIEW", "final_authority": "table_concern",
  "decision_table": { "authoritative": true, "verdict": "NEEDS_REVIEW", "deciding_row": "R4",
    "assessments": [
      { "dimension": "security", "level": "note", "coverage": "complete" },
      { "dimension": "privacy", "level": "none", "coverage": "complete" },
      { "dimension": "governance", "level": "concern", "coverage": "complete" } ] } }
```

```jsonc
// GET /api/statistics after removal (numbers illustrative)
{ "total_scans": 120, "total_files_analyzed": 9000, "total_vulnerabilities": 400,
  "verdict_counts": { "ALLOW": 12, "NEEDS_REVIEW": 100, "BLOCK": 8 } }
```
