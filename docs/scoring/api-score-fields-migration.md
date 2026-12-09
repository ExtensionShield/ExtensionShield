# Notice: numeric score fields are deprecated

Status: draft. Nothing has been published and no response has changed. The removal date is still open.

## Summary

ExtensionShield decides every verdict from its findings, through the decision table (ADR 0006). The 0 to 100 scores remain in API responses only as a summary, and they will be removed. If you read a score, switch to the verdict and the assessments now.

- **Deprecated from:** the date this notice is published.
- **Removal:** not before `<removal date, to be set>`. At least 90 days after publication.
- **Removed together, in one release.** The release will raise the decision version, and the changelog will say so.

## What to read instead

| If you read | Read instead |
|---|---|
| `overall_security_score`, `scoring_v2.overall_score`, `report_view_model.scorecard.score` | `final_verdict`: `ALLOW`, `NEEDS_REVIEW` or `BLOCK` |
| `security_score`, `privacy_score`, `governance_score`, `scoring_v2.*_score` | `decision_table.assessments[]`: one entry per dimension with `level` (`none`, `note`, `concern`, `violation`) and `coverage` (`complete`, `partial`, `none`) |
| `risk_level`, `overall_risk`, `scoring_v2.risk_level`, `report_view_model.scorecard.score_label` | `final_verdict`, and the deciding row in `decision_table.deciding_row` |
| `risk_and_signals.risk` | `decision_table.assessments[]` and `decision_table.findings[]` |
| `avg_security_score` on `/api/statistics` | verdict counts. Their field name will be given before removal. |
| The score's explanation text | `final_reasons` |

Notes:
- **`decision_table` appears only on reports the current scanner can decide.** An older report has no `decision_table`. Its `final_verdict` is still set and is never `ALLOW`. Rescan the extension to get the assessments.
- **ALLOW covers only the checks performed.** Treat any assessment with `coverage` other than `complete` as unanalyzed.
- **`total_risk_score` is a count of findings, not a score.** It stays for now and may be renamed later, with its own notice.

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
   - `Sunset: <HTTP date of removal>` (RFC 8594), added once the removal date is set;
   - `Link: <https://extensionshield.com/…/api-score-fields>; rel="deprecation"`.
3. **A final reminder** in the changelog 30 days before removal.

## Conditions before the removal date is set

These are internal, and are listed here so the date can be checked against them:
- the rollback window for the decision table has closed (not before 2027-01-08);
- the browser extension release that stops reading the score has been out for at least one release cycle;
- the first monitoring window has been reviewed;
- requests from callers other than our website and extension have been counted during the notice period, and any integrator found has been contacted.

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
