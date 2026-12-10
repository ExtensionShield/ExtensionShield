# Notice: numeric score fields are deprecated

Status: draft. Nothing has been published and no response has changed. The removal date is open (owner decision D10 in the [migration plan](decision-table-migration.md)).

## Before this notice is published

Remove this section when the notice is published. Each item is required, because a field without a usable replacement cannot be deprecated.

1. **Statistics.** `GET /api/statistics` serves `verdict_counts` (below). Today it serves only figures derived from the score.
2. **List and batch responses.** `GET /api/recent`, `GET /api/history`, `GET /api/history/private` and `POST /api/scan/batch-results` carry `assessments` on each row (below), with no findings (plan, phase 6 scope). Today rows carry them only inside `governance_bundle.decision`, which is not a documented field.

Items 1 and 2 are one release, deployed and checked before publication.
3. **Headers.** The affected endpoints send the headers listed under "How you will be told".
4. **Date.** The owner sets the removal date (D10).

## Summary

ExtensionShield decides every verdict from its findings and its coverage, through the decision table (ADR 0006). The 0 to 100 scores and the risk levels derived from them remain in API responses only as a summary, and they will be removed. If you read a score or a risk level, switch to the verdict and the assessments now.

- **Deprecated from:** the date this notice is published.
- **Removal:** not before `<removal date, to be set>`, at least 90 days after publication.
- **Removed together, in one release.** The changelog names the release. Removing these fields changes no verdict.

## Where to read the verdict

**`final_verdict` is the served decision**: `ALLOW`, `NEEDS_REVIEW` or `BLOCK`. Read it on every report. `final_authority` and `final_reasons` say what decided it and why. On the enforcement bundle the same decision is `verdict`.

**`decision_table` is optional.** Use its assessments to explain the decision only when `decision_table.authoritative` is `true` and `decision_table.verdict` matches `final_verdict`. Otherwise treat the assessments as unavailable, and do not derive them from anything else. Older reports have no `decision_table`; a fresh scan provides the assessments.

**`assessments` is on every report row**, list and detail: one entry per dimension with `dimension`, `level` and `coverage`, and no findings. It is present only when the decision table decided the served `final_verdict`; otherwise it is absent, never filled from a score. On a detail read it equals `decision_table.assessments[]` without `deciding` and `missing`.

## What to read instead

### The verdict and the risk level

| If you read | Read instead |
|---|---|
| `overall_security_score`, `scoring_v2.overall_score`, `report_view_model.scorecard.score` | `final_verdict` |
| `risk_level`, `overall_risk`, `scoring_v2.risk_level`, `report_view_model.scorecard.score_label`, and `report_view_model.raw.executive_summary.score`, `.score_label`, `.overall_security_score` and `.overall_risk_level` | `final_verdict`. When present, `decision_table.deciding_row` names the rule that decided it. |
| `scoring_v2.decision`, `.decision_reasons`, `.reasons`, `.decision_authority`, `.is_blocked`, `.needs_review` | `final_verdict`, `final_reasons`, `final_authority` |

### Security, privacy and governance

| If you read | Read instead |
|---|---|
| `security_score`, `privacy_score`, `governance_score` | `assessments[]` on any report row, or `decision_table.assessments[]` on a detail read: one entry per dimension with `level` (`none`, `note`, `concern`, `violation`) and `coverage` (`complete`, `partial`, `none`). See "Reading coverage". On `/api/history`, `security_score` holds the overall score; read `final_verdict` instead. |
| `scoring_v2.security_score`, `.privacy_score`, `.governance_score`, and `scoring_v2.security_layer`, `.privacy_layer`, `.governance_layer` with their `score`, `risk`, `risk_level`, `confidence` and `factors` | `decision_table.assessments[]` for the level and coverage, `decision_table.findings[]` for what was found |
| `risk_and_signals.risk` | `decision_table.assessments[]` and `decision_table.findings[]`. The rest of `risk_and_signals` stays. |

### Reasons, confidence and coverage

| If you read | Read instead |
|---|---|
| `scoring_v2.explanation`, `report_view_model.highlights.why_this_score`, `report_view_model.raw.executive_summary.why_this_score`, `report_view_model.scorecard.one_liner` | `final_reasons`, and `decision_table.findings[]` for the evidence |
| `overall_confidence`, `scoring_v2.overall_confidence`, `report_view_model.scorecard.confidence` | Coverage: `code_coverage` and `decision_table.assessments[].coverage`. A confidence figure has no replacement, because the verdict does not use one. |
| `scoring_v2.coverage_cap_applied`, `.coverage_cap_reason`, `.coverage_review_reasons`, `.insufficient_data` | `code_coverage` (`status`, `code_files`, `unanalyzed_files`), `decision_table.assessments[].coverage` and `.missing`, and the top-level `insufficient_data`, which stays |
| `scoring_v2.gate_results`, `.hard_gates_triggered`, `.gate_reasons`, `.gate_penalty` | `decision_table.findings[]`: each finding names its claim, its level and its evidence basis. Findings are not listed by gate id. |
| `scoring_v2.scoring_version`, `.weights_version`, `.base_overall` | `governance_bundle.decision.decision_version` and `decision_table.policy_version` |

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

1. **This notice and a changelog entry**, published on the same day.
2. **Response headers on the affected endpoints:**
   - `Deprecation: @<unix time of publication>` (RFC 9745);
   - `Link: <https://extensionshield.com/…/api-score-fields>; rel="deprecation"`;
   - `Sunset: <removal date as an HTTP date>` (RFC 8594), once the date is set. It is never earlier than the deprecation date.
3. **A final reminder** in the changelog 30 days before removal.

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
