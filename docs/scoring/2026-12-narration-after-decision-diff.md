# A model is asked only after the decision (December 2026)

No verdict, rule, gate or table change. ScoringEngine stays `2.4.20` and the
decision version stays `2.3.0`.

## Before

A scan called a model from eight places. Five of them ran before the decision:
one request for each known permission, and one each for the code findings, the
store listing, the impact cards and the privacy snapshot. Those prompts carried
text from the package or its listing, and the governance step kept some of the
answers with the evidence: a permission a model called unreasonable became an
evidence item, and model-written text and risk levels were stored in the signal
pack, the facts and the evidence index.

## Change

- One step, narration, runs after the decision (`workflow/nodes.py`,
  `core/narration.py`). It is the only code that uses the model clients, and it
  asks for two texts: the report's summary and its section text.
- The model is told the decision and nothing else: the verdict, each section's
  level and coverage, the names of the claims and gates behind them with the
  scanner's own sentence for each claim, the declared permissions that Chrome
  defines, the host access label and the capability flags. No name,
  description, code, file path, URL, host pattern or free-text reason is sent.
- A reply is shown only when it passes the checks against the decision.
  Otherwise the report keeps the scanner's own text.
- The analyzers call no model. Each known permission is recorded as not
  assessed (`is_reasonable: null`, "Analysis unavailable."), as a scan without
  a provider already recorded it. The impact cards and the privacy snapshot are
  built from the manifest and the findings.
- The governance step reads no model-written field, so the signal pack, facts,
  evidence index, rule results, coverage and verdict do not depend on a model's
  answer.
- An upload makes no model request, while it is scanned or when its report is
  read.
- A report says which of its texts a model wrote:
  `report_view_model.narration` holds `"model"` or `"scanner"` for
  `executive_summary` and for `layer_details`.
- Reports saved earlier keep their fields. They load, are served and replay as
  before.

## What a new report holds

The left column is a scan for which a model answered. A scan without a
provider already held the values on the right, except the last row.

| Field | Before, when a model answered | Now |
|---|---|---|
| `permissions_analysis.permissions_details` | the model's `is_reasonable` and reasoning for each permission | not assessed |
| `sast_results.sast_analysis` | the model's paragraph about the findings | a fixed line when there are no findings, otherwise empty |
| `webstore_analysis` | the model's paragraph about the listing | empty |
| `impact_analysis` and the impact cards | the model's buckets | built from the capability flags |
| `privacy_compliance` | the model's snapshot | built from the manifest and the findings |
| `total_findings`, `risk_distribution` | counted each permission a model called unreasonable | count code findings only |
| `summary`, `layer_details` | written from the scan results | written from the decision summary, store scans only |
| Governance bundle: `unreasonable_permissions`, `dangerous_permissions`, the facts' `webstore_analysis`, permission items in the evidence index | filled from the model's answers | empty |
| Governance bundle: `permission_analysis`, `permission_findings` | one row per permission, with the model's answer or "not assessed" | empty |

## Verification

The frozen sets are the 96 saved packages and the 60 benign ones. One of the 60
has no decision to replay, which leaves 155 cases.

| Check | Result |
|---|---|
| Replay of the 155 frozen cases | every verdict and deciding row the same: 127 NEEDS_REVIEW, 13 ALLOW, 15 BLOCK |
| A fresh scan of the 156 packages with the new code, and the old code run on the same code scanner output | every verdict the same as the frozen set and as the old code |
| The governance step before and after, on the stored analyzer output of the 155 cases | same verdict, authority, deciding row, section levels, coverage and findings; only the two permission lists in the last row above differ, in 147 cases |
| The 155 cases with a made-up model answer in every field a model used to fill, alarming and then reassuring | nothing the governance step stores differs |
| A store scan through the workflow with six different model replies | both requests come after the decision; everything except the narration text is identical |
| An upload through the API with a recording provider stub, from scan to every report read | 0 requests |
| A store scan through the API with the same stub | 2 requests, neither holding text from the package |
| A report saved with model answers inside its evidence | loads, is served with what it saved and replays to its decision |

## Not measured here

- What a real provider writes from the decision summary. The tests use a
  recording stub in place of a provider. The summary gives a model less to work
  from than the scan results did, so its text will be less specific.
- Timeouts and analyzer failures. They are reported as before; this change
  does not touch them.
