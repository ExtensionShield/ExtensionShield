# Phase 6 proposal: a report led by the verdict and the three assessments

Status: wired into the report page on local branch `phase6-report-lead-local`, not pushed. It is the second phase 6 step, after the list badge change. Plan §5, "Phase 6", has the scope.

## What the top of a report shows

`utils/reportLead.js` builds it and `components/report/ReportLead.jsx` renders it. Neither reads a numeric score; a test pins that.

1. **One prominent verdict**: Allowed, Needs review or Blocked, in place of the donut. It is the public verdict every part of the report shows, read by `readScanDecision()` with the existing source priority (the governance decision's `final_verdict` first, then the top-level and summary fields, then the score record) and withheld for an organization-scoped record. The badge and the headline both come from it, and assessments are shown only from a deciding record that agrees with it. Rendered tests pin the shared fixtures `stale_flat_allow`, `legacy_summary_alias` and `unprojected_org_record`.
2. **One plain-language sentence for the deciding rule**, such as "Some findings need a human review before you install." Older reports, which have no deciding rule, say "This older report recorded a finding that blocks this extension" or "…findings that need a human review". The exact scanner wording stays in Decision details.
3. **A scope note on every ALLOW**: it covers only the checks performed.
4. **Three tiles: Security, Privacy, Governance.** They replace the layer score cards and open the same layer details. Each shows its level and coverage and up to two concern or violation findings.
   - "Nothing found" appears only when the dimension was fully analyzed.
   - Partly analyzed with no findings reads "No findings in analyzed files", in neutral styling.
   - No coverage and no findings reads "Not analyzed", in neutral styling. A dimension with findings but no coverage keeps its level, with "Not analyzed" under it.
5. **A coverage note** when any dimension is partly or not analyzed: how many code files were not analyzed, or that coverage was recorded by an older scanner version and the extension needs a rescan. It says the report cannot be Allowed until then.

The "Decision details" and "Evidence behind this verdict" disclosures stay below the reason, collapsed. The site's methodology pop-up now says that findings and coverage decide the verdict.

## Older reports without assessments

A report whose stored evidence cannot be replayed under the current decision version gets no table record. In a random sample of 40 public reports on 2026-12-09, 22 were like this: 12 NEEDS_REVIEW and 10 BLOCK. These are the reports the "Rescan needed" path already serves. Their verdict is never ALLOW without a rescan.

For these reports the lead shows:
- **The verdict as served.**
- **A short notice:** "This report comes from an older scanner version. A fresh scan can provide the current assessments."
- **Up to three recorded reasons, as text.** For an older BLOCK this names the gate that blocked it.
- **Three tiles that read "Assessments unavailable".** They are never filled in from the old layer scores: a number turned into a level would look like an assessment the table never made.

A record that is present but does not decide, such as a preview, is treated the same way.

## Where the Risk index should appear

Recommendation, for owner decision D5:

- **Not in the hero.** The verdict and the tiles take the donut's place, so the number is not the first thing a reader compares.
- **One line in the technical details:** "Risk index 83 of 100", with the existing note that it does not set the verdict. Include it in an exported PDF in the same place. Older reports label it "from an older scan".
- **Lists and badges**: no number. The list badge change is the first phase 6 PR.
- **The extension popup**: drop "Score N/100" and sort by verdict. This needs the store release; it is not part of this branch.
- **Delete in phase 7** once the API fields are removed and the rollback window has closed.

## Notice for API consumers before numeric fields go

Fields:
- `scoring_v2` and `overall_security_score`;
- `security_score`, `privacy_score` and `governance_score`;
- `risk_and_signals.risk` and `report_view_model.scorecard.score`;
- the score-derived `risk_level`;
- `avg_security_score` on `/api/statistics`.

They appear on `/api/scan/results/{id}`, `/api/recent`, `/api/history`, `/api/statistics` and `/api/scan/enforcement_bundle/{id}`.

1. **Announce now; nothing changes in responses yet:**
   - a changelog entry and an API note naming each field and its replacement (`final_verdict` as the served decision, `final_reasons`, and `decision_table.assessments[]` when present);
   - the standard HTTP headers on those endpoints: `Deprecation` (RFC 9745), `Sunset` (RFC 8594) with the removal date, and `Link: <api note>; rel="deprecation"`.
2. **Removal date:** at least 90 days after the notice, and not before all of these hold:
   - the rollback window has closed (at least 2027-01-08 and one extension release cycle);
   - the popup release that stops reading the score has been out for one full release cycle;
   - the first production window has been reviewed.

   That points to April 2027 at the earliest.
3. **During the notice period:**
   - count requests from callers that are not our own website or popup (by Origin and User-Agent), so D10 rests on data;
   - contact any integrator found.
4. **Removal (phase 7):** drop the fields in one release, with a `DECISION_VERSION` bump and a final notice.

   Older popup versions are safe: they already treat a missing score as absent (no "Score" line, nulls sorted last).

## Suggested PR order

1. The list badge reads only the verdict (`phase6-consumers-local`, prepared).
2. The report lead wired into the report page in place of the donut and layer cards. The Risk index moves to the details. This branch has the builder, the component and tests.
3. The API deprecation notice: headers, changelog and API note. No field removed.
4. The popup, with the store release.
5. Statistics and signals read verdicts and levels.

Each PR is frontend or headers only, so frozen-bundle verdicts cannot change; vitest, lint and the site build are the checks.
