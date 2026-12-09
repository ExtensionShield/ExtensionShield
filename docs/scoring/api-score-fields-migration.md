# Notice: numeric score fields are deprecated

Status: draft. Nothing has been published and no response has changed. The removal date is still open.

## Summary

ExtensionShield decides every verdict from its findings and its coverage, through the decision table (ADR 0006). The 0 to 100 scores remain in API responses only as a summary, and they will be removed. If you read a score, switch to the verdict and the assessments now.

- **Deprecated from:** the date this notice is published.
- **Removal:** not before `<removal date, to be set>`. At least 90 days after publication.
- **Removed together, in one release.** The release will raise the decision version, and the changelog will say so.

## What to read instead

| If you read | Read instead |
|---|---|
| `overall_security_score`, `scoring_v2.overall_score`, `report_view_model.scorecard.score` | `final_verdict`: `ALLOW`, `NEEDS_REVIEW` or `BLOCK` |
| `security_score`, `privacy_score`, `governance_score`, `scoring_v2.*_score` | `decision_table.assessments[]`: one entry per dimension with `level` (`none`, `note`, `concern`, `violation`) and `coverage` (`complete`, `partial`, `none`). See "Reading coverage" below. |
| `risk_level`, `overall_risk`, `scoring_v2.risk_level`, `report_view_model.scorecard.score_label` | `final_verdict`. When present, `decision_table.deciding_row` names the rule that decided it. |
| `risk_and_signals.risk` | `decision_table.assessments[]` and `decision_table.findings[]` |
| `avg_security_score` on `/api/statistics` | verdict counts. Their field name will be given before removal. |
| The score's explanation text | `final_reasons` |

**`final_verdict` is the served decision.** Read the decision from `final_verdict`, on every report.

**`decision_table` is optional.** Use its assessments to explain that decision only when `decision_table.authoritative` is `true` and `decision_table.verdict` matches `final_verdict`. Otherwise, treat the assessments as unavailable, and do not derive them from anything else. Older reports have no `decision_table`; a fresh scan provides the assessments.

## Reading coverage

A score gave a number even when part of the extension was not analyzed. The assessments say so instead. `coverage` describes the code analysis. Partial coverage and no analysis are different, and should be handled differently:

| `coverage` | Meaning | How to read `level` |
|---|---|---|
| `complete` | The required checks completed. | `none` means nothing was found by those checks. |
| `partial` | Some required checks did not complete, or some code files were not analyzed or could not be confirmed as analyzed. | For code, `level` describes only what was analyzed. `none` means no findings in the analyzed files, not that the extension is clear. |
| `none` | The code was not analyzed for this dimension. | `none` says nothing about the code. |

Findings can also come from the manifest or the store listing, such as permissions or declared data use. Those findings count whatever the code coverage is. A dimension with `partial` or `none` coverage can still have a `note`, `concern` or `violation` from them.

An `ALLOW` from the scanner requires `complete` coverage on every dimension, and covers only the checks performed. An organization's own exception, once available, is labeled as an exception.

## Affected endpoints

- `GET /api/scan/results/{id}`
- `GET /api/recent`
- `GET /api/history`
- `GET /api/statistics`
- `GET /api/scan/enforcement_bundle/{extension_id}`: the `scoring_v2` block and the scores under `facts`.

## How you will be told

1. **This notice and a changelog entry**, published on the same day.
2. **Response headers on the affected endpoints:**
   - `Deprecation: @<unix time of publication>` (RFC 9745);
   - `Link: <https://extensionshield.com/…/api-score-fields>; rel="deprecation"`.
3. **A final reminder** in the changelog 30 days before removal.

## Before and after

```jsonc
// today
{ "final_verdict": "NEEDS_REVIEW", "overall_security_score": 73, "risk_level": "medium",
  "decision_table": { "verdict": "NEEDS_REVIEW", "deciding_row": "R4",
    "assessments": [ { "dimension": "security", "level": "note", "coverage": "complete" }, … ] } }

// after removal
{ "final_verdict": "NEEDS_REVIEW",
  "decision_table": { "verdict": "NEEDS_REVIEW", "deciding_row": "R4",
    "assessments": [ { "dimension": "security", "level": "note", "coverage": "complete" }, … ] } }
```
