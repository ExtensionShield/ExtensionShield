# Phase 5 handoff

Written at the end of phase 4 (2026-12-08). Read this, then the sections it
points to. Nothing else in the repository needs re-reading to start phase 5.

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
  ScoringEngine `2.4.19`, `DECISION_VERSION` `2.2.5`, code inventory 6,
  practice mode `0.2.0`, policy version `0+3b9d0bd25b09`.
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
in the test-set folder, under `frozen/819ce13/` (`cohort96`, `trusted60`).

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
