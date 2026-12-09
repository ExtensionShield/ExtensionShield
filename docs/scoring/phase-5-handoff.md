# Phase 5 handoff

Written at the end of phase 4 (2026-12-08) and updated as phase 5 moved. Read
this, then the sections it points to. Nothing else in the repository needs
re-reading to continue phase 5.

## Phase 5 status (2026-12-09)

Code inventory 7 is merged and live (#360). The switch evidence is decided;
plan §8, "Phase 5 (2026-12-09)", records the decisions, the reasons and the
read-only production checks.

- **Decided:** no benchmarking of the numeric score; the switch evidence is
  one inventory 7 verification scan plus a targeted batch of 22 rescans, with
  an independent check of every package that comes back ALLOW, instead of a
  full refresh of the 114 production scans.
- **Builds (local):** promotion `phase5-promotion-054` (table decides,
  `DECISION_VERSION` 2.3.0) and rollback `phase5-rollback-054`, tag
  `phase5-rollback-build` (weighted chain decides, 2.3.1), both on `054a5df`.
  The promotion build carries the risk index relabel and the methodology page;
  the rollback build restores the old methodology page.
  They replace the 2026-12-08 builds below.
- **Context-blind test:** passes for the score, store statistics and
  ChromeStats rating since rulepack rule `ENTERPRISE_GOV_BASELINE::R11` was
  made advisory (#361, `DECISION_VERSION` 2.2.7).
- **Check 1:** passed (2026-12-09 04:41 UTC).
- **22-scan batch:** done; production practice results equal offline replay on
  22/22, and every ALLOW was checked independently.
- **Owner sign-offs:** given 2026-12-09 08:30 UTC (plan §8, "Owner sign-offs"):
  ADR 0006 Accepted, policy version 0, the ADR 0003 §6 exception, a 14-day
  monitoring window and a rollback window of at least 30 days.
- **Next:** the promotion PR from `phase5-promotion-054`. Merging it is the
  production switch and needs the owner's separate approval after CI.

## Phase 5 test work (2026-12-08)

Production preparation and the phase 5 test work are complete. The switch is
not made; it waits for the owner's separate approval.

- **Production comparison:** the practice-results column and `record_scan`
  were installed on production with the owner's approval, then 114 fresh
  scans were compared. One difference, no new ALLOW: the report for
  artifact `47c4a368dadf` (prefix of `artifact.file_sha256`) is a BLOCK
  decided only by the security score (28, no
  blocking gate); policy version 0 has no row for that and reviews it
  (NEEDS_REVIEW, row R4). No review decided only by a score threshold and no
  low-confidence decision appeared in the batch.
- **Builds (local branches, not pushed):**

  | Build | Branch | Commit | `TABLE_DECIDES` | `DECISION_VERSION` |
  |---|---|---|---|---|
  | Promotion (table decides) | `phase5-promotion-inv7-local` | tip, on `8cfe217` | `True` | `2.3.0` |
  | Rollback (weighted chain decides) | `phase5-rollback-inv7-local` | tip, rollback commit on top | `False` | `2.3.1` |

  Both builds sit on code inventory 7 (`639a80b`, ScoringEngine 2.4.20),
  which sits on the static-import fix (`debd68f`). The rollback commit changes
  only the flag, the version and `_INDEPENDENT_DECISION_VERSIONS` (adds
  `2.3.0`). Both builds carry the same test tree. The earlier builds without
  inventory 7 are `phase5-tests-local` and `phase5-rollback-tests-local`.
- **Verification, identical on both builds:** pytest 2,001 passed and 1
  skipped; vitest 414 passed and 2 skipped; `npm run lint` 0 errors; frozen
  evidence recaptured at `639a80b` (no verdict change against `819ce13`):
  `verify` passes, `replay`, `table` and `serve` 96 of 96 and 59 of 59. The 114
  production reports replay to the live verdicts on the rollback build and to
  the table verdicts on the promotion build, except the 8 stored ALLOWs: their
  coverage was measured by inventory 6, so both builds serve them as
  NEEDS_REVIEW until they are rescanned (106 of 114 each). Without inventory 7
  the match was 114 of 114 on each build.
- **Tests now mode-aware:** a `decision_mode` fixture (`tests/conftest.py`)
  runs the decision tests with the table deciding and on rollback, each
  asserting what its mode should do. A failing table fails safe while it
  decides (a fresh scan errors, a stored scan goes to review) and leaves the
  weighted verdict on rollback. New coverage: reports written by the 2.3.0
  build read on 2.3.1 through detail, list and enforcement, including an
  allow-floor case; every shipped decision version stays independent;
  served-path counterparts of the direct replay tests; the website's `table_*`
  authority sentences.
- **Recorded policy version 0 behavior, unchanged:** a review decided only by
  a score threshold becomes ALLOW under the table (gap 1); its tests stay as a
  record of policy version 0. Low confidence and a score-only BLOCK have no
  table-mode verdict assertion yet; their rollback verdicts and the shared
  safety rules are tested. A fresh scan where code analysis ran does not reach
  the low-confidence rung (confidence stays above the 0.5 cutoff).
- **For the promotion PR's relabel step (website copy, not changed yet):** the
  `table_violation` sentence does not name the gate the `hard_gate` sentence
  names; `table_violation` and `table_concern` do not name the rule the
  `baseline_governance` sentence names; no `table_*` authority shows the
  "Policy decision" tag. The reasons list still carries the gate sentences.
  Tests pin today's sentences in `frontend/src/utils/reportDisplay.test.js`.
- **Broader test cleanup** (tests that still assume one scoring shape) waits
  for phases 6 and 7.

## Where things stand

- **Architecture:** the evidence-graded decision table of
  [ADR 0006](../adr/0006-evidence-graded-decision-table.md) (Proposed). Settled;
  not open for redesign.
- **Plan:** [`decision-table-migration.md`](decision-table-migration.md). §5 is
  the roadmap, §6 the owner decisions, §8 the phase records.
- **Done:** phases 0 to 4 (#353, #354, #355). The table runs beside the live
  verdict on every scan, is stored with the scan, and is served on detail reads
  as `decision_table` with `authoritative: false`.
- **Live verdict:** still the weighted score, thresholds, gates and rulepacks.
  ScoringEngine `2.4.20`, `DECISION_VERSION` `2.2.7`, code inventory 7
  (#360), R11 advisory (#361), practice mode `0.2.0`, policy version
  `0+3b9d0bd25b09`.
- **Policy version 0** reproduces the live verdict on all 155 replayable frozen
  bundles. It is the parity policy: a versioned document that a later version
  replaces without a code change.

## Decisions already made (do not reopen)

- One decision authority, `resolve()`. No second scoring engine. No number is
  an input to the table.
- Architecture first (D12): phases 4 to 7 run on policy version 0. Policy
  calibration (answer key, five-policy comparison, policy version 1, labeled
  set) is Track R, in parallel, and blocks nothing.
- Promotion uses the parity path (D8).
- The core architecture, default policy document and claim registry are open
  source (D7).
- Evidence-collection changes, safety fixes and policy changes never share a PR.
- Scanner weaknesses that are not fixed are described only in the private
  documents, never in this repository.

## Code map

| What | Where |
|---|---|
| Policy document, registry, `evaluate`, `summarize`, `stored_record` | `src/extension_shield/scoring/decision_table.py` |
| The verdict: live rungs and table rows R1 to R6 | `src/extension_shield/scoring/decision.py` (`resolve`) |
| Practice models run on every scan | `src/extension_shield/scoring/shadow.py` (`evaluate_shadow`) |
| Where a scan decides and stores the record | `src/extension_shield/workflow/governance_nodes.py` (`governance_node`) |
| Replay of a stored scan, and the served record | `src/extension_shield/api/commercial_replay.py` (`replay_independent_scan`, `_rescore`, `_table_record`) |
| Replay of the final decision and saved rules | `src/extension_shield/governance/decision_refresh.py` (`replay_final_decision`, `evaluate_saved_rules`) |
| What a response carries; list versus detail | `src/extension_shield/api/payload_helpers.py` (`refresh_governance_decision`, `_project_independent_replay`) |
| History, pointer, allow floor, practice results | `src/extension_shield/api/scan_history.py` |
| Website preview, off by default | `frontend/src/components/report/DecisionTablePreview.jsx`, `VITE_DECISION_TABLE_VIEW` |
| Frozen-evidence harness | `scripts/scoring/evidence_bundles.py` |
| Policy comparison (Track R) | `scripts/scoring/policy_comparison.py` |

## Checks to rerun after any change

The frozen bundles are not in the repository (ADR 0003 §3); they sit beside it
in the test-set folder. The current capture is `frozen/b28b353/` (inventory 7,
R11 advisory; same verdicts as `frozen/1c6dc94/` and `frozen/819ce13/`), sets `cohort96` and `trusted60`.

```
python scripts/scoring/evidence_bundles.py verify <set>
python scripts/scoring/evidence_bundles.py replay <set>   # live decision reproduces
python scripts/scoring/evidence_bundles.py table  <set>   # table equals live
python scripts/scoring/evidence_bundles.py serve  <set>   # list and detail reads
pytest
```

Expected today: 96 of 96 and 59 of 59 on every check, one trusted package not
replayable, no network call. Run with `PYTHONPATH=src`.

## What phase 5 is

One PR that makes the table the verdict, on policy version 0. Scope, gate,
acceptance and rollback: plan §5, "Phase 5". Open issues and the full list of
what phases 5 to 7 need: plan §8, "Open issues after phase 4" and "What phases
5 to 7 still need". What still depends on the scoring arithmetic: plan §4.8.

## First steps, in order

1. **Get the owner's go-ahead to prepare phase 5.** Preparation is read-only.
   The switch is a separate, explicit approval.
2. **Confirm production records practice results.** Check that the
   `record_scan` procedure and `scan_records` exist on the production database
   and that recent rows carry practice version `0.2.0` with a `decision_table`
   result. `shadow_comparison()` exists only for the SQLite store; production
   needs a query or an export read with `summarize_shadow`. This needs read
   access from the owner. If nothing is recorded, deploy first and wait for
   the owner-set window.
3. **Compare.** Every production scan where the table and the live verdict
   differ gets a driver. A review or BLOCK that the table would turn into
   ALLOW is covered by an explicit rule first or accepted by the owner, case
   by case. Check the two designed differences and decision D3 here.
4. **Census.** `evidence_bundles.py census <export>` for stored rows that will
   not re-derive; decide re-derive or "rescan needed".
5. **Safety track.** Confirm with the owner which private safety fixes are
   merged or mitigated. If one changed findings or coverage, recapture the
   frozen bundles into a new folder and rerun the checks above.
6. **Owner acceptance in writing:** ADR 0006 Accepted; policy version 0 with
   its grants and the two declaration-only blocks; the ADR 0003 §6 exception;
   the rollback window (D6).
7. **Then the promotion PR,** with a tagged rollback build tested before the
   switch. Acceptance: production verdict changes match the recorded
   comparison exactly. Any unexplained change: roll back first.

## Not part of phase 5

Gate ports, consumer and extension changes, removal of numeric fields (phase
6); deletion of the arithmetic and legacy scorecards (phase 7); any policy
change, the answer key and the policy comparison (Track R).
